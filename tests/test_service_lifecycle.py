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
            self.assertFalse(s.stop())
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


if __name__ == '__main__':
    unittest.main()
