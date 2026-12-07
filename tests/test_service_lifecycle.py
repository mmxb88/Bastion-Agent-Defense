import unittest
from threading import Event, Thread
from bastion.service_lifecycle import ServiceLifecycle


class LifecycleTests(unittest.TestCase):
    def test_clean_lifecycle(self):
        calls = []
        s = ServiceLifecycle(lambda: calls.append('admit') or True,
                             lambda: calls.append('shutdown') or True)
        self.assertFalse(s.stop())
        self.assertTrue(s.start())
        self.assertEqual(s.state, 'running')
        self.assertFalse(s.start())
        self.assertTrue(s.stop())
        self.assertEqual(s.state, 'stopped')
        self.assertFalse(s.start())
        self.assertFalse(s.stop())
        self.assertEqual(calls, ['admit', 'shutdown'])

    def test_failed_admission(self):
        s = ServiceLifecycle(lambda: False, lambda: self.fail('shutdown'))
        with self.assertRaises(RuntimeError):
            s.start()
        self.assertEqual(s.state, 'failed')
        self.assertFalse(s.start())

    def test_uncertain_shutdown(self):
        s = ServiceLifecycle(lambda: True, lambda: False)
        s.start()
        with self.assertRaises(RuntimeError):
            s.stop()
        self.assertEqual(s.state, 'failed')
        self.assertFalse(s.start())

    def test_exception_during_shutdown(self):
        def shutdown():
            raise OSError('synthetic write failure')
        s = ServiceLifecycle(lambda: True, shutdown)
        s.start()
        with self.assertRaises(OSError):
            s.stop()
        self.assertEqual(s.state, 'failed')

    def test_concurrent_start_refused(self):
        entered, release = Event(), Event()
        def admit():
            entered.set()
            return release.wait(2)
        s = ServiceLifecycle(admit, lambda: True)
        results = []
        t = Thread(target=lambda: results.append(s.start()))
        t.start()
        try:
            self.assertTrue(entered.wait(2))
            self.assertEqual(s.state, 'start_pending')
            self.assertFalse(s.start())
        finally:
            release.set()
            t.join(3)
        self.assertFalse(t.is_alive())
        self.assertEqual(results, [True])
        self.assertTrue(s.stop())

    def test_concurrent_stop_refused(self):
        entered, release = Event(), Event()
        def shutdown():
            entered.set()
            return release.wait(2)
        s = ServiceLifecycle(lambda: True, shutdown)
        s.start()
        results = []
        t = Thread(target=lambda: results.append(s.stop()))
        t.start()
        try:
            self.assertTrue(entered.wait(2))
            self.assertEqual(s.state, 'stop_pending')
            self.assertFalse(s.start())
            self.assertFalse(s.stop())
        finally:
            release.set()
            t.join(3)
        self.assertFalse(t.is_alive())
        self.assertEqual(results, [True])
        self.assertEqual(s.state, 'stopped')


    def test_stop_during_admission_is_not_lost(self):
        calls = []
        def admit():
            calls.append('admit')
            self.assertTrue(s.stop())
            self.assertFalse(s.stop())
            return True
        def shutdown():
            calls.append(s.state)
            return True
        s = ServiceLifecycle(admit, shutdown)
        self.assertFalse(s.start())
        self.assertEqual(s.state, 'stopped')
        self.assertEqual(calls, ['admit', 'stop_pending'])

    def test_deferred_stop_failure_is_terminal(self):
        def admit():
            self.assertTrue(s.stop())
            return True
        s = ServiceLifecycle(admit, lambda: False)
        with self.assertRaises(RuntimeError):
            s.start()
        self.assertEqual(s.state, 'failed')
        self.assertFalse(s.start())

    def test_admission_failure_after_stop_request(self):
        def admit():
            self.assertTrue(s.stop())
            return False
        s = ServiceLifecycle(admit, lambda: self.fail('shutdown after failed admission'))
        with self.assertRaises(RuntimeError):
            s.start()
        self.assertEqual(s.state, 'failed')


if __name__ == '__main__':
    unittest.main()
