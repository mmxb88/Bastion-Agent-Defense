"""Single-asset process review: signed synthetic events and actual native child."""
import os
import subprocess
import sys
import unittest
from threading import Event
from time import monotonic, sleep
from bastion.correlation import Event as SecurityEvent
from bastion.telemetry import Collector, Envelope, sign
from bastion.process_monitor import ProcessMonitor
from bastion.process_review import ProcessReview
from bastion.windows_process_sensor import ProcessSample, inventory

KEY = b'k' * 32


def review_for(monitor, **kwargs):
    return ProcessReview('lab-host', {'sensor': Collector(KEY,
        frozenset({'lab-host'}), frozenset({'auth_failure','egress_denied'}))},
        audience='lab', monitor=monitor, burst=1, parent_burst=1,
        churn=1, **kwargs)


def message(identifier='one', *, asset='lab-host', kind='auth_failure', issued=100):
    return Envelope('sensor','lab',identifier,issued,SecurityEvent(asset,'synthetic-user',kind))


def wait_review(session, predicate):
    deadline = monotonic()+5
    while monotonic()<deadline:
        report=session.poll()
        if predicate(report):
            return report
        if report.status not in ('starting','routine','review','urgent_review'):
            raise AssertionError('review failed: '+report.status)
        sleep(.01)
    raise AssertionError('review condition not reached')


class ReviewTests(unittest.TestCase):
    def setUp(self):
        self.release=Event()
        self.now=100
        a=ProcessSample(10,1,'a.exe')
        b=ProcessSample(11,10,'b.exe')
        clock=lambda:self.now
        self.monitor=ProcessMonitor(interval=.01,source=lambda:(a,b) if self.release.is_set() else (a,), observation_clock=clock)
        self.session=review_for(self.monitor,window=5,clock=clock,wall_clock=lambda:self.now)
        self.addCleanup(self.session.close)
        self.session.start()
        wait_review(self.session,lambda r:r.status=='routine')

    def test_signed_cooccurrence_and_expiry(self):
        e=message()
        self.assertEqual(self.session.ingest(e,sign(e,KEY)).status,'observed')
        self.release.set()
        report=wait_review(self.session,lambda r:bool(r.signals))
        self.assertEqual(report.signals,('cross_source_cooccurrence',))
        self.assertEqual((report.security_events,report.security_kinds),(1,('auth_failure',)))
        self.now+=5
        report=self.session.poll()
        self.assertEqual((report.security_events,report.signals),(0,()))

    def test_forgery_scope_and_duplicate(self):
        e=message()
        self.assertEqual(self.session.ingest(e,b'x'*32).status,'unauthorized')
        other=message(asset='other-host')
        self.assertEqual(self.session.ingest(other,sign(other,KEY)).status,'unauthorized')
        unpermitted=message(kind='decoy_access')
        self.assertEqual(self.session.ingest(unpermitted,sign(unpermitted,KEY)).status,'unauthorized')
        self.assertEqual(self.session.poll().security_events,0)
        self.assertEqual(self.session.ingest(e,sign(e,KEY)).status,'observed')
        self.assertEqual(self.session.ingest(e,sign(e,KEY)).status,'duplicate')
        self.assertEqual(self.session.poll().security_events,1)

    def test_visibility_failure_cannot_be_review(self):
        self.assertTrue(self.monitor.close())
        self.assertEqual(self.session.poll().status,'process_visibility_uncertain')
        e=message()
        self.assertEqual(self.session.ingest(e,sign(e,KEY)).status,'review_unavailable')

    def test_admitted_event_expires_during_process_loss(self):
        e=message()
        self.assertEqual(self.session.ingest(e,sign(e,KEY)).status,'observed')
        self.assertTrue(self.monitor.close())
        report=self.session.poll()
        self.assertEqual((report.status,report.security_events),('process_visibility_uncertain',1))
        self.now+=5
        self.assertEqual(self.session.poll().security_events,0)

    def test_degraded_clock_rollback_cannot_resurrect_event(self):
        e=message()
        self.assertEqual(self.session.ingest(e,sign(e,KEY)).status,'observed')
        self.assertTrue(self.monitor.close())
        self.assertEqual(self.session.poll().security_events,1)
        self.now-=1
        self.assertEqual(self.session.poll().status,'clock_invalid')
        self.now+=2
        report=self.session.poll()
        self.assertEqual((report.status,report.security_events),('clock_invalid',0))

    def test_no_restart_after_close(self):
        self.assertTrue(self.session.close())
        self.assertEqual(self.session.poll().status,'stopped')
        with self.assertRaises(RuntimeError):
            self.session.start()

    def test_urgent_security_review_preserved(self):
        monitor=ProcessMonitor(interval=.01,source=lambda:(ProcessSample(10,1,'a.exe'),))
        session=ProcessReview('lab-host',{'sensor':Collector(KEY,
            frozenset({'lab-host'}),frozenset({'decoy_access'}))},
            audience='lab',monitor=monitor,wall_clock=lambda:100)
        self.addCleanup(session.close)
        session.start()
        wait_review(session,lambda r:r.status=='routine')
        e=message(kind='decoy_access')
        self.assertEqual(session.ingest(e,sign(e,KEY)).tier,'urgent_review')
        report=session.poll()
        self.assertEqual((report.status,report.security_tier,report.process.status),
                         ('urgent_review','urgent_review','routine'))
        self.assertEqual(report.signals,())

    def test_different_observation_clock_refused(self):
        with self.assertRaises(ValueError):
            review_for(ProcessMonitor(source=lambda:()), clock=lambda:100)

    def test_clock_rollback_latches(self):
        self.now-=1
        self.assertEqual(self.session.poll().status,'review_unavailable')
        self.now+=2
        self.assertEqual(self.session.poll().status,'review_unavailable')


@unittest.skipUnless(sys.platform=='win32','native Windows required')
class NativeReviewTests(unittest.TestCase):
    def test_actual_process_and_signed_event_cooccurrence(self):
        selected={os.getpid()}
        # Narrow the real native inventory to controlled fixture PIDs.
        # No unrelated process can satisfy this integration assertion.
        def source():
            pids=frozenset(selected)
            return tuple(p for p in inventory() if p.pid in pids)
        monitor=ProcessMonitor(interval=.05,source=source)
        session=review_for(monitor,wall_clock=lambda:100)
        self.addCleanup(session.close)
        session.start()
        wait_review(session,lambda r:r.status=='routine')
        with subprocess.Popen([sys.executable,'-I','-c','import sys; sys.stdin.buffer.read(1)'],
                              stdin=subprocess.PIPE,stdout=subprocess.DEVNULL,
                              stderr=subprocess.DEVNULL) as child:
            try:
                selected.add(child.pid)
                e=message()
                self.assertEqual(session.ingest(e,sign(e,KEY)).status,'observed')
                result=wait_review(session,lambda r:'cross_source_cooccurrence' in r.signals)
                self.assertGreaterEqual(result.process.appearances,1)
                self.assertEqual(result.security_kinds,('auth_failure',))
                self.assertIsNone(child.poll())
            finally:
                child.stdin.close()
                child.wait(timeout=10)
            wait_review(session,lambda r:r.process is not None and r.process.departures>=1)
        self.assertTrue(session.close(2))
        print('NATIVE_PROCESS_SIGNED_REVIEW=OK',flush=True)
