import sys
import unittest
from threading import Event
from bastion.windows_scm import (supervise, run_scm, START_PENDING, RUNNING,
                                 STOP_PENDING, STOPPED)


class ScmContractTests(unittest.TestCase):
    def test_normal_stop(self):
        events, calls, stop = [], [], Event()
        def report(state, code):
            events.append((state, code))
            if state == RUNNING:
                stop.set()
        result = supervise(lambda: calls.append('admit') or True,
                           lambda: calls.append('shutdown') or True, stop, report)
        self.assertEqual(result, 0)
        self.assertEqual(events, [(START_PENDING, 0), (RUNNING, 0),
                                  (STOP_PENDING, 0), (STOPPED, 0)])
        self.assertEqual(calls, ['admit', 'shutdown'])

    def test_refused_admission(self):
        events = []
        result = supervise(lambda: False, lambda: self.fail('unexpected shutdown'),
                           Event(), lambda s, c: events.append((s, c)))
        self.assertEqual(result, 1)
        self.assertEqual(events, [(START_PENDING, 0), (STOPPED, 1)])

    def test_uncertain_shutdown(self):
        stop, events = Event(), []
        stop.set()
        result = supervise(lambda: True, lambda: False, stop,
                           lambda s, c: events.append((s, c)))
        self.assertEqual(result, 1)
        self.assertEqual(events, [(START_PENDING, 0), (STOP_PENDING, 0), (STOPPED, 1)])

    def test_failed_running_notification_cleans_up(self):
        events, calls = [], []
        def report(s, c):
            events.append((s, c))
            if s == RUNNING:
                raise OSError('synthetic SCM refusal')
        self.assertEqual(supervise(lambda: True, lambda: calls.append('stop') or True,
                                   Event(), report), 1)
        self.assertEqual(calls, ['stop'])
        self.assertEqual(events[-1], (STOPPED, 1))

    def test_idle_fault_reports_pending_before_cleanup(self):
        events=[]
        def shutdown():
            self.assertEqual(events[-1],(STOP_PENDING,0))
            return True
        self.assertEqual(supervise(lambda:True,shutdown,Event(),
            lambda s,c:events.append((s,c)),idle=lambda:False,interval=.01),1)
        self.assertEqual(events,[(START_PENDING,0),(RUNNING,0),(STOP_PENDING,0),(STOPPED,1)])

    def test_fault_cleanup_survives_pending_notification_failure(self):
        events,calls=[],[]
        def report(s,c):
            events.append((s,c))
            if s==STOP_PENDING:
                raise OSError('fixture notification failure')
        self.assertEqual(supervise(lambda:True,lambda:calls.append('stop') or True,
            Event(),report,idle=lambda:False,interval=.01),1)
        self.assertEqual(calls,['stop'])
        self.assertEqual(events[-1],(STOPPED,1))

    @unittest.skipIf(sys.platform == 'win32', 'non-Windows refusal only')
    def test_non_windows_refusal(self):
        with self.assertRaises(RuntimeError):
            run_scm('BastionLab', lambda: self.fail('admission'), lambda: True)


if __name__ == '__main__':
    unittest.main()
