"""Periodic process observation: bounded failures and one actual native child."""
import os
import subprocess
import sys
import unittest
from unittest.mock import patch
from threading import Event
from time import monotonic, sleep
from bastion.process_monitor import ProcessMonitor
from bastion.windows_process_sensor import ProcessSample


def until(monitor, predicate, timeout=5):
    deadline = monotonic() + timeout
    while monotonic() < deadline:
        report = monitor.drain()
        if predicate(report):
            return report
        if report.status not in ('starting', 'healthy'):
            raise AssertionError('monitor failed: ' + report.status)
        sleep(.01)
    raise AssertionError('monitor condition not reached')


class MonitorTests(unittest.TestCase):
    def setUp(self):
        self.a = ProcessSample(10, 1, 'a.exe')
        self.b = ProcessSample(11, 10, 'b.exe')

    def test_periodic_changes_and_drain_once(self):
        release = Event()
        calls = [0]
        def source():
            calls[0] += 1
            return (self.a,self.b) if release.is_set() else (self.a,)
        monitor = ProcessMonitor(interval=.01, source=source)
        self.addCleanup(monitor.close)
        monitor.start()
        until(monitor, lambda r: r.status == 'healthy')
        release.set()
        report = until(monitor, lambda r: bool(r.batches))
        self.assertEqual(report.batches[0].appeared, (self.b,))
        self.assertEqual(monitor.drain().batches, ())
        self.assertGreaterEqual(report.samples, 2)
        self.assertTrue(monitor.close())
        self.assertEqual(monitor.drain().status, 'stopped')
        with self.assertRaises(RuntimeError):
            monitor.start()

    def test_delivery_overflow_latches_and_retains_prior_batch(self):
        calls = [0]
        def source():
            calls[0] += 1
            return (self.a,self.b) if calls[0] % 2 == 0 else (self.a,)
        monitor = ProcessMonitor(interval=.01, max_batches=1, source=source)
        self.addCleanup(monitor.close)
        monitor.start()
        monitor._thread.join(5)
        self.assertFalse(monitor._thread.is_alive())
        report = monitor.drain()
        self.assertEqual(report.status, 'delivery_capacity')
        self.assertEqual(report.batches[0].appeared, (self.b,))
        self.assertEqual(report.samples, 2)
        self.assertEqual(monitor.drain().status, 'delivery_capacity')

    def test_source_failure_is_not_empty_inventory(self):
        def source():
            raise OSError('synthetic sensor failure')
        monitor = ProcessMonitor(interval=.01, source=source)
        self.addCleanup(monitor.close)
        monitor.start()
        report = until(monitor, lambda r: r.status == 'source_unavailable')
        self.assertEqual((report.samples,report.batches),(0,()))

    def test_invalid_snapshot_latches(self):
        monitor = ProcessMonitor(interval=.01, source=lambda: ())
        self.addCleanup(monitor.close)
        monitor.start()
        self.assertEqual(until(monitor, lambda r:r.status == 'invalid_snapshot').samples,0)

    def test_blocked_source_gap_and_bounded_close(self):
        entered, release = Event(), Event()
        def source():
            entered.set()
            release.wait(5)
            return (self.a,)
        monitor = ProcessMonitor(interval=.01, max_gap=.1, source=source)
        self.addCleanup(monitor.close)
        self.addCleanup(release.set)
        monitor.start()
        self.assertTrue(entered.wait(2))
        report = until(monitor, lambda r:r.status == 'sample_gap')
        self.assertEqual(report.samples,0)
        self.assertFalse(monitor.close(0))
        release.set()
        self.assertTrue(monitor.close(2))
        self.assertEqual(monitor.drain().status,'sample_gap')
        self.assertEqual(monitor.drain().batches,())

    def test_independent_watchdog_preserves_accepted_batch(self):
        entered,release=Event(),Event()
        calls=[0]
        def source():
            calls[0]+=1
            if calls[0]==1:
                return (self.a,)
            if calls[0]==2:
                return (self.a,self.b)
            entered.set()
            release.wait(5)
            return (self.a,)
        monitor=ProcessMonitor(interval=.01,max_gap=.2,source=source)
        self.addCleanup(monitor.close,2)
        self.addCleanup(release.set)
        monitor.start()
        self.assertTrue(entered.wait(2))
        # Do not drain until the watchdog independently exits.
        monitor._watchdog.join(3)
        self.assertFalse(monitor._watchdog.is_alive())
        self.assertTrue(monitor._stop.is_set())
        report=monitor.drain()
        self.assertEqual(report.status,'sample_gap')
        self.assertEqual(report.samples,2)
        self.assertEqual(len(report.batches),1)
        self.assertEqual(report.batches[0].appeared,(self.b,))
        self.assertFalse(monitor.close(0))
        release.set()
        self.assertTrue(monitor.close(2))
        self.assertEqual(monitor.drain().batches,())
        self.assertEqual(monitor.drain().status,'sample_gap')

    def test_watchdog_shutdown_during_normal_operation(self):
        monitor=ProcessMonitor(interval=.01,source=lambda:(self.a,))
        self.addCleanup(monitor.close,2)
        monitor.start()
        until(monitor,lambda r:r.status=='healthy')
        self.assertTrue(monitor.close(2))
        self.assertFalse(monitor._thread.is_alive())
        self.assertFalse(monitor._watchdog.is_alive())
        self.assertEqual(monitor.drain().status,'stopped')

    def test_thread_allocation_failure_latches_without_phantom_worker(self):
        monitor=ProcessMonitor(source=lambda:(self.a,))
        with patch('bastion.process_monitor.Thread',side_effect=RuntimeError('fixture allocation')):
            with self.assertRaises(RuntimeError):
                monitor.start()
        self.assertEqual(monitor.drain().status,'source_unavailable')
        self.assertTrue(monitor.close(0))
        with self.assertRaises(RuntimeError):
            monitor.start()

    def test_watchdog_start_failure_closes_started_worker(self):
        from threading import Thread
        real_start=Thread.start
        def start(thread):
            if thread.name=='bastion-process-watchdog':
                raise RuntimeError('fixture startup')
            return real_start(thread)
        monitor=ProcessMonitor(source=lambda:(self.a,))
        self.addCleanup(monitor.close,2)
        with patch('bastion.process_monitor.Thread.start',new=start):
            with self.assertRaises(RuntimeError):
                monitor.start()
        self.assertEqual(monitor.drain().status,'source_unavailable')
        self.assertTrue(monitor.close(2))
        self.assertFalse(monitor._thread.is_alive())
        with self.assertRaises(RuntimeError):
            monitor.start()

    def test_invalid_policy_and_stop_before_start(self):
        for kw in ({'interval':False},{'max_gap':1},{'max_pending':0},
                   {'max_batches':129},{'capacity':False},{'source':1}):
            with self.assertRaises(ValueError):
                ProcessMonitor(**kw)
        monitor = ProcessMonitor(source=lambda: self.fail('unexpected source'))
        self.assertTrue(monitor.close())
        with self.assertRaises(RuntimeError):
            monitor.start()


@unittest.skipUnless(sys.platform == 'win32', 'native Windows required')
class NativeMonitorTests(unittest.TestCase):
    def test_background_observes_real_child_lifetime(self):
        monitor = ProcessMonitor(interval=.05, max_gap=10)
        self.addCleanup(monitor.close)
        monitor.start()
        until(monitor, lambda r:r.status=='healthy')
        with subprocess.Popen([sys.executable, '-I', '-c',
                               'import sys; sys.stdin.buffer.read(1)'],
                               stdin=subprocess.PIPE, stdout=subprocess.DEVNULL,
                               stderr=subprocess.DEVNULL) as child:
            try:
                report = until(monitor, lambda r:any(
                    s.pid == child.pid and s.parent_pid == os.getpid()
                    for b in r.batches for s in b.appeared))
                self.assertEqual(report.status,'healthy')
                self.assertIsNone(child.poll())
            finally:
                child.stdin.close()
                child.wait(timeout=10)
            report = until(monitor, lambda r:any(
                s.pid == child.pid for b in r.batches for s in b.disappeared))
            self.assertEqual(report.status,'healthy')
        self.assertTrue(monitor.close(2))
        self.assertEqual(monitor.drain().status,'stopped')
        print('NATIVE_PROCESS_BACKGROUND_LIFETIME=OK', flush=True)
