import unittest
from bastion.observation_continuity import ContinuityTracker
from bastion.windows_endpoint_observer import Observation, ServiceState, Status


def sample(pid=100, state='running', freshness='recent_unverified'):
    return Observation(ServiceState(state,pid),Status('limited',observed=100),freshness)


class ContinuityTests(unittest.TestCase):
    def test_restart_latched_across_recovery(self):
        tracker=ContinuityTracker()
        self.assertEqual(tracker.update(sample(),0).interruptions,0)
        changed=tracker.update(sample(101),5)
        self.assertEqual(changed.last_interruption,'service_identity_changed')
        recovered=tracker.update(sample(101),10)
        self.assertEqual(recovered.current,'recent_unverified')
        self.assertEqual(recovered.last_interruption,'service_identity_changed')
        self.assertEqual(recovered.interruptions,1)

    def test_stopped_and_unavailable_are_not_coverage(self):
        tracker=ContinuityTracker()
        stopped=tracker.update(sample(0,'stopped','historical'),0)
        self.assertEqual(stopped.current,'service_not_running')
        self.assertEqual(tracker.update(sample(0,'stopped','historical'),1).interruptions,1)
        self.assertEqual(tracker.update(None,2).current,'service_uncertain')
        self.assertEqual(tracker.update(sample(),3).interruptions,2)

    def test_gap_boundary(self):
        tracker=ContinuityTracker(max_gap=15)
        tracker.update(sample(),0)
        self.assertEqual(tracker.update(sample(),14).current,'recent_unverified')
        self.assertEqual(tracker.update(sample(),29).current,'observation_gap')

    def test_bad_clock_and_reversal(self):
        tracker=ContinuityTracker()
        tracker.update(sample(),10)
        for invalid in (True,float('nan'),float('inf'),None,9):
            self.assertEqual(tracker.update(sample(),invalid).current,'clock_uncertain')
        self.assertEqual(tracker.update(sample(),11).last_interruption,'clock_uncertain')

    def test_stale_and_uncertain_snapshot(self):
        tracker=ContinuityTracker()
        self.assertEqual(tracker.update(sample(freshness='stale_or_clock_uncertain'),1).current,'snapshot_unavailable_or_stale')
        self.assertEqual(tracker.update(sample(),2).last_interruption,'snapshot_unavailable_or_stale')
        self.assertEqual(tracker.update(sample(0),3).current,'service_uncertain')

    def test_invalid_configuration(self):
        for value in (0,-1,True,float('inf')):
            with self.assertRaises(ValueError):
                ContinuityTracker(max_gap=value)


    def test_timestamp_rollback_retains_high_water_mark(self):
        tracker=ContinuityTracker()
        def observed(stamp,pid=100):
            return Observation(ServiceState('running',pid),Status('limited',observed=stamp),'recent_unverified')
        self.assertEqual(tracker.update(observed(120),0).current,'recent_unverified')
        self.assertEqual(tracker.update(observed(119),5).current,'snapshot_timestamp_regressed')
        self.assertEqual(tracker.update(observed(118,101),10).current,'service_identity_changed')
        self.assertEqual(tracker.update(observed(119,101),15).current,'snapshot_timestamp_regressed')
        recovered=tracker.update(observed(121,101),20)
        self.assertEqual(recovered.current,'recent_unverified')
        self.assertEqual(recovered.last_interruption,'snapshot_timestamp_regressed')

    def test_evidence_sequence_regression_survives_unavailable_report(self):
        tracker=ContinuityTracker()
        def observed(seq,stamp,evidence='verified'):
            return Observation(ServiceState('running',100),
                Status('limited',evidence=evidence,sequence=seq,observed=stamp),'recent_unverified')
        tracker.update(observed(12,100),0)
        self.assertEqual(tracker.update(observed(0,105,'unavailable'),5).current,'recent_unverified')
        self.assertEqual(tracker.update(observed(11,110),10).current,'evidence_sequence_regressed')
        self.assertEqual(tracker.update(observed(12,115),15).current,'recent_unverified')

    def test_invalid_recent_projection_not_counted_as_valid(self):
        tracker=ContinuityTracker()
        for invalid in (None,Status('limited',observed=True),Status('limited',observed=100,sequence=-1)):
            result=Observation(ServiceState('running',100),invalid,'recent_unverified')
            self.assertEqual(tracker.update(result,0).current,'snapshot_unavailable_or_stale')
