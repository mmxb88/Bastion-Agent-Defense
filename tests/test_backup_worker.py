import time
import unittest
from threading import Event
from bastion.backup_worker import BackupWorker
from bastion.correlation import Event as SecurityEvent
import test_snapshot_store as fixture


class BackupTests(unittest.TestCase):
    setUp=fixture.StoreTests.setUp
    open=fixture.StoreTests.open
    new=fixture.StoreTests.new
    event=fixture.StoreTests.event
    recover=fixture.StoreTests.recover

    def worker(self,**kw):
        opts=dict(interval=0.02,stall_after=5,wall_clock=lambda:self.wall)
        opts.update(kw)
        w=BackupWorker(self.store,self.h,**opts)
        self.addCleanup(w.close,2)
        return w

    def until(self,predicate):
        deadline=time.monotonic()+3
        while time.monotonic()<deadline:
            if predicate(): return
            time.sleep(0.005)
        self.fail('worker condition timed out')

    def test_periodic_publication_and_recovery(self):
        self.event(0)
        w=self.worker()
        self.assertEqual(w.health().status,'not_started')
        w.start()
        self.until(lambda:w.health().successes>=2)
        self.assertTrue(w.close(2))
        self.assertEqual(w.health().status,'stopped')
        self.assertEqual(self.recover()[0],1)
        self.assertGreaterEqual(self.anchor.read()[0],2)

    def test_latched_failure(self):
        self.store._advance=lambda old,new:False
        w=self.worker()
        w.start()
        self.until(lambda:'backup_failed' in w.health().reasons)
        self.assertTrue(w.close(2))
        self.assertEqual(w.health().successes,0)
        self.assertEqual(self.anchor.read()[0],0)
        self.assertTrue(self.h.observe(SecurityEvent('api','alice','access_denied')).accepted)

    def test_stalled_anchor_does_not_lock_horizon(self):
        entered,release=Event(),Event()
        original=self.store._advance
        def blocked(old,new):
            entered.set()
            if not release.wait(4): raise RuntimeError('timeout')
            return original(old,new)
        self.store._advance=blocked
        clock=[0]
        w=self.worker(clock=lambda:clock[0])
        self.addCleanup(release.set)
        w.start()
        try:
            self.assertTrue(entered.wait(2))
            self.assertTrue(self.h.observe(SecurityEvent('api','alice','access_denied')).accepted)
            clock[0]=5
            self.assertIn('backup_stalled',w.health().reasons)
            self.assertFalse(w.close(0))
        finally:
            release.set()
        self.assertTrue(w.close(2))
        self.assertEqual(w.health().generation,1)
        self.assertEqual(w.health().status,'degraded')

    def test_one_lifecycle(self):
        w=self.worker(interval=60)
        w.start()
        with self.assertRaises(RuntimeError): w.start()
        self.assertTrue(w.close(2))
        with self.assertRaises(RuntimeError): w.start()

    def test_close_before_start(self):
        w=self.worker()
        self.assertTrue(w.close())
        self.assertEqual(w.health().status,'stopped')
        with self.assertRaises(RuntimeError): w.start()

    def test_invalid_parameters(self):
        for val in (True,0,float('nan'),86401):
            with self.assertRaises(ValueError): self.worker(interval=val)
        w=self.worker()
        with self.assertRaises(ValueError): w.close(-1)

    def test_clock_rollback_visible(self):
        clock=[5]
        w=self.worker(clock=lambda:clock[0],interval=60)
        w.start()
        self.until(lambda:w.health().successes==1)
        clock[0]=4
        self.assertIn('clock_invalid',w.health().reasons)
        self.assertTrue(w.close(2))
