import unittest
from contextlib import contextmanager
from threading import Event
from bastion.service_core import CoreLease
from bastion.windows_scm import supervise, RUNNING, STOPPED


class CoreLeaseTests(unittest.TestCase):
    def test_hold_until_final_verification(self):
        calls = []
        @contextmanager
        def opened():
            calls.append('open')
            try:
                yield lambda: calls.append('verify') or True
            finally:
                calls.append('release')
        lease = CoreLease(opened)
        self.assertTrue(lease.admit())
        self.assertEqual(calls, ['open'])
        self.assertTrue(lease.shutdown())
        self.assertEqual(calls, ['open', 'verify', 'release'])
        with self.assertRaises(RuntimeError):
            lease.admit()
        with self.assertRaises(RuntimeError):
            lease.shutdown()

    def test_admission_failure_releases_partial_context(self):
        calls = []
        @contextmanager
        def opened():
            try:
                raise ValueError('synthetic admission failure')
                yield
            finally:
                calls.append('release')
        lease = CoreLease(opened)
        with self.assertRaises(ValueError):
            lease.admit()
        self.assertEqual(calls, ['release'])
        with self.assertRaises(RuntimeError):
            lease.admit()

    def test_invalid_finalizer_releases_context(self):
        calls = []
        @contextmanager
        def opened():
            try:
                yield None
            finally:
                calls.append('release')
        with self.assertRaises(TypeError):
            CoreLease(opened).admit()
        self.assertEqual(calls, ['release'])

    def test_uncertain_final_verification_releases_context(self):
        calls = []
        @contextmanager
        def opened():
            try:
                yield lambda: False
            finally:
                calls.append('release')
        lease = CoreLease(opened)
        lease.admit()
        with self.assertRaises(RuntimeError):
            lease.shutdown()
        self.assertEqual(calls, ['release'])

    def test_release_failure_not_reported_as_clean_stop(self):
        @contextmanager
        def opened():
            yield lambda: True
            raise OSError('synthetic release failure')
        lease = CoreLease(opened)
        stop, events = Event(), []
        def report(state, code):
            events.append((state, code))
            if state == RUNNING:
                stop.set()
        self.assertEqual(supervise(lease.admit, lease.shutdown, stop, report), 1)
        self.assertEqual(events[-1], (STOPPED, 1))

    def test_report_running_only_while_lease_held(self):
        held, stop = [], Event()
        @contextmanager
        def opened():
            held.append(True)
            try:
                yield lambda: bool(held)
            finally:
                held.pop()
        lease = CoreLease(opened)
        def report(state, code):
            if state == RUNNING:
                self.assertEqual(held, [True])
                stop.set()
            if state == STOPPED:
                self.assertEqual(held, [])
        self.assertEqual(supervise(lease.admit, lease.shutdown, stop, report), 0)


if __name__ == '__main__':
    unittest.main()
