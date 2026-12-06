"""Observation-only triage for trusted correlation signals."""
from .correlation import Observation


def priority(observation):
    """Return a review tier, never an enforcement decision."""
    if type(observation) is not Observation or not observation.accepted:
        return 'visibility_degraded'
    signals = frozenset(observation.signals)
    if 'decoy_contact' in signals or {'distributed_activity', 'multi_stage_activity'} <= signals:
        return 'urgent_review'
    if signals:
        return 'review'
    return 'routine'
