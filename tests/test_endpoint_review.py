"""Combined review of trusted laboratory observations; no enforcement."""
import os
import socket
import subprocess
import sys
import unittest
from threading import Event
from time import perf_counter, sleep
from bastion.correlation import Event as SecurityEvent
from bastion.telemetry import Collector, Envelope, sign
from bastion.process_monitor import ProcessMonitor
from bastion.endpoint_review import EndpointReview
from bastion.windows_process_identity import ProcessIdentity, inspect_identity
from bastion.windows_process_sensor import ProcessSample, inventory
from bastion.windows_tcp_sensor import TcpEndpoint

KEY=b'k'*32


def session_for(monitor,identity,**kw):
    return EndpointReview('lab-host',{'sensor':Collector(KEY,
        frozenset({'lab-host'}),frozenset({'auth_failure','decoy_access'}))},
        audience='lab',monitor=monitor,identity=identity,burst=1,
        parent_burst=1,churn=1,wall_clock=lambda:100,**kw)


def envelope(kind='auth_failure',asset='lab-host'):
    return Envelope('sensor','lab','event-one',100,SecurityEvent(asset,'lab-user',kind))


def until(session,predicate):
    deadline=perf_counter()+5
    while perf_counter()<deadline:
        result=session.poll()
        if predicate(result):
            return result
        if result.visibility not in ('healthy','starting'):
            raise AssertionError('unexpected visibility: '+result.visibility)
        sleep(.02)
    raise AssertionError('condition not reached')


class EndpointTests(unittest.TestCase):
    def setUp(self):
        self.release=Event()
        self.listener=False
        self.broken=False
        self.identity=ProcessIdentity(42,100)
        a=ProcessSample(42,1,'lab.exe')
        b=ProcessSample(43,42,'child.exe')
        monitor=ProcessMonitor(interval=.01,observation_clock=perf_counter,
                               source=lambda:(a,b) if self.release.is_set() else (a,))
        self.monitor=monitor
        def tcp(**kw):
            if self.broken:
                raise OSError('synthetic sensor fault')
            return (TcpEndpoint(4,'127.0.0.1',1234,None,None,2,42),) if self.listener else ()
        self.session=session_for(monitor,self.identity,identity_source=lambda pid:self.identity,
                                 tcp_source=tcp)
        self.addCleanup(self.session.close)
        self.assertEqual(self.session.poll().visibility,'new')
        self.session.start()
        until(self.session,lambda r:r.visibility=='healthy')

    def test_three_source_cooccurrence(self):
        self.release.set()
        until(self.session,lambda r:r.process.process.status=='review')
        e=envelope()
        self.assertEqual(self.session.ingest(e,sign(e,KEY)).status,'observed')
        self.listener=True
        result=self.session.poll()
        self.assertEqual((result.visibility,result.priority),('healthy','review'))
        self.assertEqual(result.signals,('process_network_cooccurrence',
                         'three_source_cooccurrence','network_security_cooccurrence'))

    def test_tcp_fault_preserves_urgent_security_priority(self):
        e=envelope('decoy_access')
        self.assertEqual(self.session.ingest(e,sign(e,KEY)).tier,'urgent_review')
        self.broken=True
        result=self.session.poll()
        self.assertEqual((result.visibility,result.priority,result.signals),
                         ('degraded','urgent_review',()))
        self.broken=False
        self.assertEqual(self.session.poll().visibility,'degraded')

    def test_forgery_cannot_create_combined_signal(self):
        self.assertEqual(self.session.ingest(envelope(),b'x'*32).status,'unauthorized')
        self.listener=True
        result=self.session.poll()
        self.assertEqual(result.priority,'review')
        self.assertEqual(result.signals,())
        self.assertEqual(result.process.security_events,0)

    def test_wrong_asset_refused(self):
        e=envelope(asset='other-host')
        self.assertEqual(self.session.ingest(e,sign(e,KEY)).status,'unauthorized')
        self.assertEqual(self.session.poll().process.security_events,0)

    def test_process_loss_not_healthy(self):
        self.assertTrue(self.monitor.close())
        result=self.session.poll()
        self.assertEqual((result.visibility,result.priority,result.signals),
                         ('degraded','undetermined',()))

    def test_close_and_no_restart(self):
        self.assertTrue(self.session.close())
        self.assertEqual(self.session.poll().visibility,'stopped')
        with self.assertRaises(RuntimeError):
            self.session.start()

    def test_invalid_close_does_not_stop(self):
        with self.assertRaises(ValueError):
            self.session.close(float('nan'))
        self.assertEqual(self.session.poll().visibility,'healthy')


@unittest.skipUnless(sys.platform=='win32','native Windows required')
class NativeEndpointTests(unittest.TestCase):
    def test_actual_listener_process_and_signed_event(self):
        selected={os.getpid()}
        def source():
            pids=frozenset(selected)
            return tuple(p for p in inventory() if p.pid in pids)
        monitor=ProcessMonitor(interval=.05,source=source,observation_clock=perf_counter)
        session=session_for(monitor,inspect_identity(os.getpid()))
        self.addCleanup(session.close)
        session.start()
        until(session,lambda r:r.visibility=='healthy')
        with subprocess.Popen([sys.executable,'-I','-c','import sys; sys.stdin.buffer.read(1)'],
                              stdin=subprocess.PIPE,stdout=subprocess.DEVNULL,
                              stderr=subprocess.DEVNULL) as child:
            try:
                selected.add(child.pid)
                until(session,lambda r:r.process.process.status=='review')
                e=envelope()
                self.assertEqual(session.ingest(e,sign(e,KEY)).status,'observed')
                with socket.socket(socket.AF_INET,socket.SOCK_STREAM) as listener:
                    listener.bind(('127.0.0.1',0))
                    listener.listen(1)
                    result=session.poll()
                    self.assertEqual((result.visibility,result.priority),('healthy','review'))
                    self.assertIn('three_source_cooccurrence',result.signals)
                    self.assertIn('new_listener_observed',result.tcp.signals)
                    self.assertIsNone(child.poll())
            finally:
                child.stdin.close()
                child.wait(timeout=10)
        self.assertTrue(session.close(2))
        print('NATIVE_ENDPOINT_THREE_SOURCE_REVIEW=OK',flush=True)


class AuthenticationEndpointTests(unittest.TestCase):
    def setUp(self):
        from bastion.authentication_review import AuthenticationMonitor
        from bastion.windows_security_log import AuthenticationEvent,SecuritySnapshot
        self.Event,self.Snapshot=AuthenticationEvent,SecuritySnapshot
        self.snapshot=SecuritySnapshot('ok')
        self.listener=False
        self.release=Event()
        identity=ProcessIdentity(42,100)
        a=ProcessSample(42,1,'lab.exe')
        b=ProcessSample(43,42,'child.exe')
        monitor=ProcessMonitor(interval=.01,observation_clock=perf_counter,
            source=lambda:(a,b) if self.release.is_set() else (a,))
        auth=AuthenticationMonitor(clock=lambda:100,threshold=1,
            source=lambda **kw:self.snapshot)
        self.session=session_for(monitor,identity,identity_source=lambda pid:identity,
            tcp_source=lambda **kw:(TcpEndpoint(4,'127.0.0.1',1234,None,None,2,42),)
                if self.listener else (),authentication_monitor=auth)
        self.addCleanup(self.session.close)
        self.session.start()
        self.wait_limited(lambda r:r.visibility=='limited')

    def wait_limited(self,predicate):
        deadline=perf_counter()+5
        while perf_counter()<deadline:
            result=self.session.poll()
            if predicate(result):
                return result
            sleep(.02)
        self.fail('condition not reached')

    def failure(self):
        self.snapshot=self.Snapshot('ok',(self.Event(1,4625,'1970-01-01T00:01:39Z'),))

    def test_empty_log_is_limited_not_routine(self):
        report=self.session.poll()
        self.assertEqual((report.visibility,report.priority),('limited','undetermined'))
        self.assertEqual(report.authentication.failures,0)

    def test_combined_signals_without_attribution(self):
        self.release.set()
        self.wait_limited(lambda r:r.process.process is not None and r.process.process.status=='review')
        self.listener=True
        self.failure()
        report=self.session.poll()
        self.assertEqual((report.visibility,report.priority),('limited','review'))
        self.assertIn('authentication_failure_review',report.signals)
        self.assertIn('process_authentication_review',report.signals)
        self.assertIn('network_authentication_review',report.signals)
        self.assertEqual(report.process.security_events,0)

    def test_log_fault_preserves_urgent_signed_event(self):
        e=envelope('decoy_access')
        self.assertEqual(self.session.ingest(e,sign(e,KEY)).tier,'urgent_review')
        self.snapshot=self.Snapshot('unavailable')
        report=self.session.poll()
        self.assertEqual((report.visibility,report.priority),('degraded','urgent_review'))
        self.assertIn('authentication_visibility_degraded',report.signals)
        self.snapshot=self.Snapshot('ok')
        self.assertEqual(self.session.poll().visibility,'degraded')

    def test_log_fault_not_routine(self):
        self.snapshot=self.Snapshot('unavailable')
        report=self.session.poll()
        self.assertEqual((report.visibility,report.priority),('degraded','undetermined'))
