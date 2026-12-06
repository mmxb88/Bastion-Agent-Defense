import sqlite3
import tempfile
import unittest
from concurrent.futures import ThreadPoolExecutor
from contextlib import closing
from pathlib import Path
from bastion.audit import AuditError
from bastion.checkpoint_store import CheckpointStore
from bastion.restart_latch import RestartLatch
from bastion.restart_budget import RestartBudget
from bastion.restart_supervisor import RestartSupervisor
from bastion.supervisor import Health, probe
import test_supervisor as fixture


class LatchTests(unittest.TestCase):
    child=fixture.SupervisorTests.child

    def setUp(self):
        tmp=tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.path=Path(tmp.name)/'latch'
        self.latch=self.open(initialize=True)

    def open(self,**kw):
        return RestartLatch(CheckpointStore(self.path,b'l'*32,instance='lab',stream='restart-latch',**kw))

    def supervisor(self,p,port,**kw):
        opts=dict(spawn=lambda:self.fail('unexpected spawn'),preflight=lambda:True,probe=probe,
                  cooldown=0,latch=self.latch)
        opts.update(kw)
        return RestartSupervisor(p,port,**opts)

    def test_first_reason_immutable(self):
        self.assertIsNone(self.latch.read())
        self.assertEqual(self.latch.trip('clock_invalid'),'clock_invalid')
        self.assertEqual(self.latch.trip('preflight_rejected'),'clock_invalid')
        self.assertEqual(self.open().read(),'clock_invalid')

    def test_concurrent_first_fault(self):
        latches=[self.open() for _ in range(8)]
        with ThreadPoolExecutor(max_workers=8) as pool:
            results=list(pool.map(lambda pair:pair[0].trip(pair[1]),zip(latches,['clock_invalid','preflight_rejected']*4)))
        self.assertEqual(len(set(results)),1)
        self.assertEqual(self.open().read(),results[0])

    def test_reopen_supervisor_remains_blocked(self):
        p,port=self.child()
        s=self.supervisor(p,port,probe=lambda *args:Health('authentication_failed'))
        self.assertEqual(s.sample().reason,'live_child_unhealthy')
        p.kill();p.wait(timeout=5)
        self.assertEqual(self.supervisor(p,port,latch=self.open()).sample().reason,'live_child_unhealthy')

    def test_external_trip_blocks_live_child(self):
        p,port=self.child()
        s=self.supervisor(p,port)
        self.assertEqual(s.sample().status,'healthy')
        self.open().trip('preflight_rejected')
        self.assertEqual(s.sample().reason,'preflight_rejected')
        self.assertIsNone(p.poll())

    def test_missing_latch_blocks(self):
        p,port=self.child()
        s=self.supervisor(p,port)
        self.path.unlink()
        p.kill();p.wait(timeout=5)
        self.assertEqual(s.sample().reason,'fault_persistence_failed')
        self.assertFalse(self.path.exists())
        with self.assertRaises(sqlite3.Error): self.open()

    def test_tampering_rejected(self):
        self.latch.trip('clock_invalid')
        with closing(sqlite3.connect(self.path)) as db,db:
            db.execute('UPDATE anchor SET digest=?',(b'x'*32,))
        with self.assertRaises(AuditError): self.open()

    def test_live_rollback_detected(self):
        old=self.path.read_bytes()
        self.latch.trip('clock_invalid')
        self.path.write_bytes(old)
        with self.assertRaises(AuditError): self.latch.read()

    def test_invalid_reason_and_stream(self):
        with self.assertRaises(ValueError): self.latch.trip('arbitrary')
        other=CheckpointStore(self.path.with_name('other'),b'l'*32,instance='lab',stream='horizon',initialize=True)
        with self.assertRaises(ValueError): RestartLatch(other)

    def test_budget_and_latch_separate_keys(self):
        p,port=self.child()
        b=RestartBudget(CheckpointStore(self.path.with_name('budget'),b'l'*32,instance='lab',
                                       stream='restart-budget',initialize=True),limit=3)
        with self.assertRaises(ValueError): self.supervisor(p,port,budget=b)

    def test_persistence_failure_stays_blocked_in_memory(self):
        p,port=self.child()
        s=self.supervisor(p,port,probe=lambda *args:Health('authentication_failed'))
        self.latch.trip=lambda reason: (_ for _ in ()).throw(OSError('unavailable'))
        self.assertEqual(s.sample().reason,'fault_persistence_failed')
        self.assertEqual(s.sample().status,'blocked')
        self.assertIsNone(p.poll())
