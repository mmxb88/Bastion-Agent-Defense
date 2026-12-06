import unittest
from bastion.visibility import MAX, VisibilityMonitor


class VisibilityTests(unittest.TestCase):
    def setUp(self):
        self.now = 0
        self.monitor = VisibilityMonitor(stall_after=5, clock=lambda: self.now)
        self.q = dict(enqueued=0, dropped=0, completed=0, worker_errors=0,
                      pending=0, active=0, closed=False, worker_alive=True)
        self.s = dict(observed=0, lost=0, review=0, urgent_review=0)

    def sample(self, **changes):
        self.q.update(changes)
        return self.monitor.sample(self.q, self.s)

    def test_idle_never_stalls(self):
        self.assertEqual(self.sample().status, 'healthy')
        self.now = 100
        self.assertEqual(self.sample().status, 'healthy')

    def test_active_stall_latched(self):
        self.sample(enqueued=1, active=1)
        self.now = 4
        self.assertEqual(self.sample().status, 'healthy')
        self.now = 5
        self.assertIn('delivery_stalled', self.sample().reasons)
        self.assertIn('delivery_stalled', self.sample(active=0, completed=1).reasons)

    def test_progress_resets_timer(self):
        self.sample(enqueued=2, active=1, pending=1)
        self.now = 4
        self.sample(completed=1, pending=0)
        self.now = 8
        self.assertEqual(self.sample().status, 'healthy')
        self.now = 9
        self.assertIn('delivery_stalled', self.sample().reasons)

    def test_queue_loss(self):
        self.assertIn('event_loss', self.sample(dropped=1).reasons)

    def test_sink_loss(self):
        self.s['lost'] = 1
        self.assertIn('event_loss', self.sample().reasons)

    def test_worker_error(self):
        self.assertIn('event_loss', self.sample(enqueued=1, completed=1, worker_errors=1).reasons)

    def test_dead_worker(self):
        self.assertIn('worker_exited', self.sample(worker_alive=False).reasons)

    def test_closed_with_work(self):
        self.assertIn('undelivered_work', self.sample(closed=True, worker_alive=False, enqueued=1, pending=1).reasons)

    def test_normal_close(self):
        self.assertEqual(self.sample(closed=True, worker_alive=False).status, 'closed')

    def test_reset(self):
        self.sample(enqueued=1, completed=1)
        self.assertIn('counter_reset', self.sample(enqueued=0, completed=0).reasons)

    def test_saturation(self):
        self.assertIn('counter_saturated', self.sample(dropped=MAX).reasons)

    def test_clock_rollback(self):
        self.now = 10
        self.sample()
        self.now = 9
        self.assertIn('invalid_snapshot_or_clock', self.sample().reasons)

    def test_malformed_and_inconsistent(self):
        self.assertIn('invalid_snapshot_or_clock', self.sample(pending=1).reasons)
        self.assertEqual(self.monitor.sample({}, None).status, 'degraded')

    def test_invalid_config(self):
        for value in (0, True, float('nan'), 3601):
            with self.assertRaises(ValueError): VisibilityMonitor(stall_after=value)
