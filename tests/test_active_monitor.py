"""V83 periodic health monitoring with real runtime and loopback HTTP."""
from threading import Event
import unittest
from unittest.mock import patch
from bastion.active_monitor import ActiveMonitor
import test_active_gate as fixture


class MonitorTests(unittest.TestCase):
    setUp = fixture.ActiveRuntimeTests.setUp
    open = fixture.ActiveRuntimeTests.open
    new = fixture.ActiveRuntimeTests.new
    event = fixture.ActiveRuntimeTests.event
    publish = fixture.ActiveRuntimeTests.publish
    configure = fixture.ActiveRuntimeTests.configure
    app = fixture.ActiveRuntimeTests.app
    start = fixture.ActiveRuntimeTests.start
    until = fixture.ActiveRuntimeTests.until
    listen = fixture.ActiveRuntimeTests.listen
    request = fixture.ActiveRuntimeTests.request
    ready = fixture.ActiveRuntimeTests.ready

    def monitor(self, gate):
        monitor = ActiveMonitor(gate, interval=.01)
        self.addCleanup(monitor.close, 2)
        monitor.start()
        return monitor

    def test_idle_configuration_fault_latches_without_request(self):
        runtime, gate = self.ready()
        monitor = self.monitor(gate)
        self.until(lambda: monitor.status == 'healthy')
        original = self.data
        self.data += b' '
        self.until(lambda: monitor.status == 'configuration_uncertain')
        self.data = original
        self.assertEqual(self.request('bob')[0], 503)
        self.assertTrue(monitor.close(2))
        self.assertEqual(monitor.status, 'configuration_uncertain')

    def test_idle_real_backup_failure(self):
        runtime, gate = self.ready()
        monitor = self.monitor(gate)
        self.until(lambda: monitor.status == 'healthy')
        self.store._advance = lambda old, new: False
        self.until(lambda: monitor.status == 'backup_uncertain')
        self.assertEqual(self.request('bob')[0], 503)
        self.assertTrue(monitor.close(2))

    def test_blocked_probe_refuses_requests_and_stop_without_waiting(self):
        runtime, gate = self.ready()
        entered, release = Event(), Event()
        original = runtime.health

        def blocked():
            entered.set()
            if not release.wait(5):
                raise RuntimeError('test probe timeout')
            return original()

        with patch.object(runtime, 'health', side_effect=blocked):
            monitor = self.monitor(gate)
            try:
                self.assertTrue(entered.wait(2))
                self.assertEqual(gate.inspect(), 'checking')
                self.assertEqual(self.request('bob')[0], 503)
                self.assertFalse(monitor.close(0))
                self.assertEqual(gate.inspect(), 'stopped')
                self.assertEqual(self.request('bob')[0], 503)
            finally:
                release.set()
                self.assertTrue(monitor.close(2))
        self.assertEqual(gate.inspect(), 'stopped')

    def test_clean_stop_and_no_restart(self):
        runtime, gate = self.ready()
        monitor = self.monitor(gate)
        self.until(lambda: monitor.status == 'healthy')
        self.assertTrue(monitor.close(2))
        self.assertEqual(monitor.status, 'stopped')
        self.assertEqual(self.request('bob')[0], 503)
        with self.assertRaises(RuntimeError):
            monitor.start()

    def test_close_before_start_and_invalid_options(self):
        runtime, gate = self.ready()
        for value in (False, 0, 61, float('nan')):
            with self.assertRaises(ValueError):
                ActiveMonitor(gate, interval=value)
        monitor = ActiveMonitor(gate)
        with self.assertRaises(ValueError):
            monitor.close(-1)
        self.assertTrue(monitor.close())
        self.assertEqual(monitor.status, 'stopped')
        with self.assertRaises(RuntimeError):
            monitor.start()
        self.assertEqual(self.request('bob')[0], 503)
