"""Live queue and loopback HTTP integration; synthetic local identities."""
import unittest
from bastion.visibility import VisibilityMonitor
import test_queued_denials as fixture


class LiveVisibilityTests(unittest.TestCase):
    per_peer = 64
    global_limit = 64
    setUp = fixture.QueueHTTPTests.setUp
    request = fixture.QueueHTTPTests.request
    command = fixture.QueueHTTPTests.command
    block_sink = fixture.QueueHTTPTests.block_sink

    def sample(self):
        return self.monitor.sample(self.denial_collector.snapshot(), self.sink.snapshot())

    def monitor_setup(self):
        self.now = 0
        self.monitor = VisibilityMonitor(stall_after=5, clock=lambda: self.now)

    def test_stall_and_recovery_preserve_security(self):
        self.monitor_setup()
        entered, release = self.block_sink()
        self.assertEqual(self.command().status, 'contained')
        try:
            self.assertEqual(self.request()[0], 403)
            self.assertTrue(entered.wait(2))
            self.assertEqual(self.sample().status, 'healthy')
            self.now = 5
            self.assertIn('delivery_stalled', self.sample().reasons)
            self.assertEqual(self.request('bob')[0], 200)
            self.assertEqual(self.request()[0], 403)
        finally:
            release.set()
        self.assertTrue(self.denial_collector.close(2))
        self.assertEqual(self.sink.snapshot()['observed'], 2)
        self.assertIn('delivery_stalled', self.sample().reasons)

    def test_loss_on_real_queue(self):
        self.monitor_setup()
        entered, release = self.block_sink()
        self.assertEqual(self.command().status, 'contained')
        try:
            self.assertEqual(self.request()[0], 403)
            self.assertTrue(entered.wait(2))
            for _ in range(3):
                self.assertEqual(self.request()[0], 403)
            self.assertEqual(self.denial_collector.snapshot()['dropped'], 1)
            self.assertIn('event_loss', self.sample().reasons)
        finally:
            release.set()
        self.assertTrue(self.denial_collector.close(2))
        self.assertIn('event_loss', self.sample().reasons)

    def test_idle_then_clean_shutdown(self):
        self.monitor_setup()
        self.assertEqual(self.sample().status, 'healthy')
        self.now = 100
        self.assertEqual(self.sample().status, 'healthy')
        self.assertTrue(self.denial_collector.close(2))
        self.assertEqual(self.sample().status, 'closed')
