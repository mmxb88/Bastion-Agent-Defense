"""Deterministic synthetic workload characterization, not attack validation."""
import unittest
from bastion.process_behavior import ProcessBehavior
from bastion.process_changes import Changes
from bastion.process_monitor import MonitorReport
from bastion.windows_process_sensor import ProcessSample


def evaluate(count, group, *, depart=False, gap=False):
    now = [100]
    engine = ProcessBehavior(clock=lambda: now[0])
    assert engine.consume(MonitorReport('healthy', (), 1)).status == 'routine'
    samples = tuple(ProcessSample(1000+i, 100+i//group, 'lab.exe')
                    for i in range(count))
    if samples:
        result = engine.consume(MonitorReport('healthy',
            (Changes('observed', appeared=samples, observed_at=now[0]),), 2))
    else:
        result = engine.consume(MonitorReport('healthy', (), 2))
    if depart:
        now[0] += 1
        result = engine.consume(MonitorReport('healthy',
            (Changes('observed', disappeared=samples, observed_at=now[0]),), 3))
    if gap:
        result = engine.consume(MonitorReport('sample_gap', (), 3))
    return result


class CalibrationTests(unittest.TestCase):
    def test_normal_and_high_volume_legitimate_controls(self):
        for count in range(1, 20):
            with self.subTest(count=count):
                self.assertEqual(evaluate(count, 1).status, 'routine')
        # A legitimate batch of workers can look unusual. Preserve the review
        # signal rather than misrepresenting it as proof of malicious intent.
        result = evaluate(24, 24)
        self.assertEqual(result.status, 'review')
        self.assertEqual(result.signals, ('appearance_burst','parent_pid_activity'))

    def test_threshold_boundaries(self):
        for count in (9,10,11,19,20,21):
            with self.subTest(count=count):
                result = evaluate(count, count)
                self.assertEqual('appearance_burst' in result.signals, count >= 20)
                self.assertEqual('parent_pid_activity' in result.signals, count >= 10)
                self.assertEqual('process_churn' in result.signals, False)
                self.assertEqual('process_churn' in evaluate(count,count,depart=True).signals,
                                 count >= 20)

    def test_visibility_fault_overrides_all_activity_signals(self):
        result = evaluate(24,24,depart=True,gap=True)
        self.assertEqual((result.status,result.signals),('visibility_uncertain',()))

    def test_synthetic_matrix_reports_review_not_malware(self):
        # Intentionally simple labelled workloads. These labels describe only
        # whether investigation is warranted under this chosen policy.
        routine = [evaluate(n,1) for n in range(1,20)]
        unusual = [evaluate(n,1) for n in range(20,40)]
        benign_busy = [evaluate(n,n) for n in range(20,40)]
        self.assertEqual(sum(x.status=='review' for x in routine),0)
        self.assertEqual(sum(x.status=='review' for x in unusual),20)
        self.assertEqual(sum(x.status=='review' for x in benign_busy),20)
        print('SYNTHETIC_REVIEW_MATRIX routine=0/19 unusual=20/20 benign_busy=20/20')
