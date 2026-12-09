"""Native signed job restriction integration; fixed owned benign worker only."""
import sys
import unittest
from dataclasses import replace
from threading import Event
from time import monotonic, sleep
from bastion.admin import Command,Credential,authenticate
from bastion.controlled_job import controlled_job_lab

KEY=b'k'*32
KEYS={'operator':Credential(KEY,frozenset({'lab'}),frozenset({'approve','revoke'}))}


@unittest.skipUnless(sys.platform=='win32','native Windows required')
class NativeControlledJobTests(unittest.TestCase):
    def setUp(self):
        self.now=100
        self.context=controlled_job_lab('lab',KEYS,clock=lambda:self.now,
                                        wall_clock=lambda:self.now)
        self.session=self.context.__enter__()
        self.addCleanup(self.context.__exit__,None,None,None)
        self.cmd=Command('operator',self.session.audience,'one','approve',
                         self.session.scope,100,110,5)

    def send(self,cmd=None,tag=None):
        cmd=cmd or self.cmd
        return self.session.execute(cmd,authenticate(cmd,KEY) if tag is None else tag)

    def test_native_signed_restriction_and_expiry(self):
        self.assertEqual(self.session.probe(),'allowed')
        result=self.send()
        self.assertEqual(result.status,'restricted')
        self.assertEqual(self.session.probe(),'denied')
        self.now=105
        self.assertEqual(self.session.poll().status,'clear')
        self.assertEqual(self.session.probe(),'allowed')
        self.assertEqual(self.send().status,'replay')
        print('NATIVE_SIGNED_JOB_EXPIRY=OK',flush=True)

    def test_native_signed_revocation(self):
        result=self.send()
        self.assertEqual(result.status,'restricted')
        self.assertEqual(self.session.probe(),'denied')
        revoke=replace(self.cmd,nonce='two',operation='revoke',value=result.revision+1)
        self.assertEqual(self.send(revoke).status,'not_current')
        self.assertEqual(self.session.probe(),'denied')
        self.assertEqual(self.send(replace(revoke,nonce='three',value=result.revision)).status,'revoked')
        self.assertEqual(self.session.probe(),'allowed')
        print('NATIVE_SIGNED_JOB_REVOCATION=OK',flush=True)

    def test_forgery_cannot_change_native_job(self):
        self.assertEqual(self.send(tag=b'x'*32).status,'unauthorized')
        self.assertEqual(self.session.probe(),'allowed')
        self.assertEqual(self.send().status,'restricted')
        revoke=replace(self.cmd,nonce='two',operation='revoke',value=1)
        self.assertEqual(self.send(revoke,b'x'*32).status,'unauthorized')
        self.assertEqual(self.session.probe(),'denied')

    def test_rollback_latches_native_session(self):
        self.assertEqual(self.send().status,'restricted')
        self.now=99
        self.assertEqual(self.session.poll().status,'unavailable')
        self.now=106
        self.assertEqual(self.session.probe(),'unavailable')
        self.assertEqual(self.send().status,'unavailable')


    def test_expiry_during_native_restriction_restores_owned_worker(self):
        original=self.session._job.restrict
        transitions=[]
        def slow_restrict(enabled):
            original(enabled)
            transitions.append(enabled)
            if enabled:
                self.now=105
        self.session._job.restrict=slow_restrict
        self.assertEqual(self.send().status,'unavailable')
        self.assertEqual(transitions,[True,False])
        self.assertEqual(self.session.poll().status,'clear')
        self.assertEqual(self.session.probe(),'allowed')

    def test_clock_uncertainty_during_native_restriction_latches(self):
        original=self.session._job.restrict
        transitions=[]
        def uncertain_restrict(enabled):
            original(enabled)
            transitions.append(enabled)
            if enabled:
                self.now=99
        self.session._job.restrict=uncertain_restrict
        self.assertEqual(self.send().status,'unavailable')
        self.now=106
        self.assertEqual(self.session.poll().status,'unavailable')
        self.assertEqual(transitions,[True])
        self.assertEqual(self.session._job.probe(),'denied')


class MonitorPolicyTests(unittest.TestCase):
    def test_invalid_intervals_fail_before_native_allocation(self):
        for interval in (True, 0, .049, 1.01, float('nan'), float('inf'), 'fast'):
            with self.subTest(interval=interval):
                with self.assertRaises(ValueError):
                    with controlled_job_lab('lab',KEYS,monitor_interval=interval):
                        self.fail('invalid interval accepted')


@unittest.skipUnless(sys.platform=='win32','native Windows required')
class NativeMonitoredJobTests(unittest.TestCase):
    def setUp(self):
        self.now=100
        self.context=controlled_job_lab('lab',KEYS,clock=lambda:self.now,
            wall_clock=lambda:self.now,monitor_interval=.05)
        self.session=self.context.__enter__()
        self.addCleanup(self.context.__exit__,None,None,None)
        self.cmd=Command('operator',self.session.audience,'one','approve',
                         self.session.scope,100,110,5)

    def approve(self):
        self.assertEqual(self.session.execute(self.cmd,authenticate(self.cmd,KEY)).status,
                         'restricted')

    def wait_state(self,expected):
        deadline=monotonic()+3
        while monotonic()<deadline:
            if self.session.status()==expected:
                return
            sleep(.01)
        self.assertEqual(self.session.status(),expected)

    def raw_probe(self):
        # Inspect the owned worker without triggering session reconciliation.
        with self.session._lock:
            return self.session._job.probe()

    def test_idle_expiry_restores_native_job(self):
        self.approve()
        self.assertEqual(self.raw_probe(),'denied')
        self.now=105
        self.wait_state('clear')
        self.assertEqual(self.raw_probe(),'allowed')
        print('NATIVE_IDLE_JOB_EXPIRY=OK',flush=True)

    def test_idle_rollback_latches_without_release(self):
        self.approve()
        self.now=99
        self.wait_state('unavailable')
        self.now=106
        self.assertEqual(self.raw_probe(),'denied')
        self.assertEqual(self.session.poll().status,'unavailable')
        self.assertEqual(self.session.probe(),'unavailable')
        print('NATIVE_IDLE_JOB_ROLLBACK=OK',flush=True)

    def test_context_joins_monitor_before_native_cleanup(self):
        # A separate context is closed explicitly while the monitor is live.
        with controlled_job_lab('lab',KEYS,monitor_interval=.05) as session:
            monitor=session._monitor
            self.assertTrue(monitor.is_alive())
        self.assertFalse(monitor.is_alive())
        self.assertEqual(session.status(),'unavailable')
        self.assertEqual(session.poll().status,'unavailable')
        print('NATIVE_JOB_MONITOR_JOIN=OK',flush=True)

    def test_monitor_native_failure_latches_without_retry(self):
        self.approve()
        attempted=Event()
        calls=[]
        def fail_release(enabled):
            calls.append(enabled)
            attempted.set()
            raise RuntimeError('injected native failure')
        with self.session._lock:
            self.session._job.restrict=fail_release
            self.now=105
        self.assertTrue(attempted.wait(3))
        self.wait_state('unavailable')
        self.assertEqual(self.session.poll().status,'unavailable')
        self.assertEqual(calls,[False])
        self.assertEqual(self.raw_probe(),'denied')


    def test_idle_integrity_readback_failure_latches(self):
        self.approve()
        attempted=Event()
        def failed_readback(expected):
            attempted.set()
            raise OSError('injected readback failure')
        with self.session._lock:
            self.session._job.verify=failed_readback
        self.assertTrue(attempted.wait(3))
        self.wait_state('unavailable')
        self.now=105
        self.assertEqual(self.session.poll().status,'unavailable')
        self.assertEqual(self.raw_probe(),'denied')
        print('NATIVE_IDLE_JOB_READBACK_FAULT=OK',flush=True)


@unittest.skipUnless(sys.platform=='win32','native Windows required')
class NativeJobIntegrityTests(unittest.TestCase):
    def test_actual_limit_readback_mismatch(self):
        with controlled_job_lab('lab',KEYS) as session:
            session._job.verify(False)
            with self.assertRaises(RuntimeError):
                session._job.verify(True)
            self.assertEqual(session.poll().status,'unavailable')
            self.assertEqual(session.probe(),'unavailable')
            print('NATIVE_JOB_LIMIT_MISMATCH=OK',flush=True)

    def test_membership_query_failure(self):
        with controlled_job_lab('lab',KEYS) as session:
            def failed_membership(*args):
                raise OSError('injected membership query failure')
            session._job._member=failed_membership
            self.assertEqual(session.poll().status,'unavailable')
            self.assertEqual(session.probe(),'unavailable')

    def test_owned_worker_exit_invalidates_session(self):
        with controlled_job_lab('lab',KEYS) as session:
            # Stop only the fixed worker through its normal input protocol.
            session._job._child.stdin.write(b'q')
            session._job._child.stdin.flush()
            session._job._child.wait(timeout=5)
            self.assertEqual(session.poll().status,'unavailable')
            self.assertEqual(session.probe(),'unavailable')


@unittest.skipUnless(sys.platform=='win32','native Windows required')
class NativeJournaledJobTests(unittest.TestCase):
    def test_native_restriction_and_expiry_are_anchored(self):
        import tempfile
        import json
        from pathlib import Path
        from bastion.audit import Audit,ZERO
        from bastion.job_transition_journal import JobTransitionJournal
        with tempfile.TemporaryDirectory() as tmp:
            audit=Audit(Path(tmp)/'job.db',b'a'*32,stream='native-job')
            cp=[(0,ZERO)]
            def advance(old,new):
                if old!=cp[0]:
                    return False
                cp[0]=new
                return True
            journal=JobTransitionJournal(audit,lambda:cp[0],advance)
            now=[100]
            with controlled_job_lab('lab',KEYS,clock=lambda:now[0],
                    wall_clock=lambda:now[0],journal=journal) as session:
                cmd=Command('operator',session.audience,'one','approve',session.scope,100,110,5)
                self.assertEqual(session.execute(cmd,authenticate(cmd,KEY)).status,'restricted')
                self.assertEqual(session.probe(),'denied')
                now[0]=105
                self.assertEqual(session.poll().status,'clear')
                self.assertEqual(session.probe(),'allowed')
                rows=[json.loads(raw) for _,raw in audit.recent_payloads(cp[0])]
                self.assertEqual([(r[0],r[3]) for r in rows],
                    [('job_restrict','intent'),('job_restrict','result:verified'),
                     ('job_restore','intent'),('job_restore','result:verified')])
