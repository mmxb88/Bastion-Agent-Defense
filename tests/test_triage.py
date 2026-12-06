"""Designed, labeled event streams: characterization, not independent validation."""
import unittest
from bastion.correlation import Correlator, Event, Observation
from bastion.triage import priority


def stream(kind, count, actors=1, asset='api'):
    return [(0, Event(asset, str(i % actors), kind)) for i in range(count)]


# Labels describe hypothetical incident ground truth, not inferred intent.
CASES = (
    ('normal_typo', False, stream('auth_failure', 2)),
    ('benign_shared_outage', False, stream('auth_failure', 12, 6)),
    ('benign_permission_change', False, stream('access_denied', 12, 6)),
    ('benign_maintenance', False, stream('auth_failure', 1) + stream('integrity_alert', 1) + stream('access_denied', 1)),
    ('benign_multi_asset', False, stream('auth_failure', 6, 6, 'a') + stream('auth_failure', 6, 6, 'b')),
    ('benign_scheduled_decoy_check', False, stream('decoy_access', 1)),
    ('hostile_decoy_contact', True, stream('decoy_access', 1)),
    ('hostile_distributed_multisignal', True, stream('auth_failure', 10, 5) + stream('access_denied', 1) + stream('egress_denied', 1)),
    ('hostile_distributed_auth', True, stream('auth_failure', 12, 6)),
    ('hostile_single_actor_multisignal', True, stream('auth_failure', 1) + stream('access_denied', 1) + stream('egress_denied', 1)),
    ('hostile_sparse', True, [(0, Event('api', 'x', 'auth_failure')), (121, Event('api', 'x', 'access_denied'))]),
    ('hostile_single_denial', True, stream('access_denied', 1)),
)


def characterize():
    rows = []
    for name, hostile, events in CASES:
        now = 0
        correlator = Correlator(clock=lambda: now)
        tiers = set()
        for now, event in events:
            tiers.add(priority(correlator.observe(event)))
        rows.append((name, hostile, bool(tiers & {'review', 'urgent_review'}), 'urgent_review' in tiers))
    return rows


def confusion(rows, column):
    return tuple(sum(row[1] == actual and row[column] == predicted for row in rows)
                 for actual, predicted in ((True, True), (False, True), (False, False), (True, False)))


class TriageTests(unittest.TestCase):
    def test_routine(self): self.assertEqual(priority(Observation(True, 'observed')), 'routine')
    def test_distributed_review(self): self.assertEqual(priority(Observation(True, 'observed', ('distributed_activity',))), 'review')
    def test_multisignal_review(self): self.assertEqual(priority(Observation(True, 'observed', ('multi_stage_activity',))), 'review')
    def test_combined_urgent(self): self.assertEqual(priority(Observation(True, 'observed', ('distributed_activity', 'multi_stage_activity'))), 'urgent_review')
    def test_decoy_urgent(self): self.assertEqual(priority(Observation(True, 'observed', ('decoy_contact',))), 'urgent_review')
    def test_visibility(self): self.assertEqual(priority(Observation(False, 'telemetry_capacity', ('visibility_degraded',))), 'visibility_degraded')
    def test_invalid(self): self.assertEqual(priority(None), 'visibility_degraded')
    def test_characterization(self):
        rows = characterize()
        self.assertEqual(len(rows), 12)
        self.assertEqual(confusion(rows, 2), (4, 4, 2, 2))
        self.assertEqual(confusion(rows, 3), (2, 1, 5, 4))


if __name__ == '__main__':
    rows = characterize()
    for row in rows: print(*row, sep=',')
    print('any_review TP FP TN FN:', confusion(rows, 2))
    print('urgent_review TP FP TN FN:', confusion(rows, 3))
