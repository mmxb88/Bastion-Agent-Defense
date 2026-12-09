"""Read-only co-occurrence of defense anomalies, not attack attribution.

One observation cycle, with no inference from historical fault fields.
No service action, remediation, or claim of continuous coverage.
"""
from dataclasses import dataclass
from math import isfinite
from .observation_continuity import Continuity
from .policy_watch import PolicyObservation
from .distribution_watch import DistributionObservation

_SERVICE={'service_not_running','service_identity_changed',
          'snapshot_timestamp_regressed','evidence_sequence_regressed'}
_SERVICE_OTHER={'recent_unverified','clock_uncertain','observation_gap',
                'service_uncertain','snapshot_unavailable_or_stale','not_observed'}


@dataclass(frozen=True)
class DefenseObservation:
    status:str
    signals:tuple=()


def correlate(service,policy,distribution,started,finished):
    """Require two fresh confirmed abnormalities within a bounded cycle."""
    if (type(started) not in (int,float) or type(finished) not in (int,float)
            or not isfinite(started) or not isfinite(finished)
            or not 0<=started<=finished or finished-started>10):
        return DefenseObservation('uncertain')
    if type(service) is not Continuity or service.current not in _SERVICE|_SERVICE_OTHER:
        return DefenseObservation('uncertain')
    if (policy is not None and (type(policy) is not PolicyObservation
            or policy.current not in ('matched','changed','missing','unavailable'))):
        return DefenseObservation('uncertain')
    if (distribution is not None and (type(distribution) is not DistributionObservation
            or distribution.current not in ('matched','changed','unavailable'))):
        return DefenseObservation('uncertain')
    affected=[]
    if service.current in _SERVICE:
        affected.append('service')
    if policy is not None and policy.current in ('changed','missing'):
        affected.append('policy')
    if distribution is not None and distribution.current=='changed':
        affected.append('distribution')
    if len(affected)>=2:
        return DefenseObservation('review',tuple(affected))
    if (service.current!='recent_unverified' or policy is None
            or distribution is None or policy.current!='matched'
            or distribution.current!='matched'):
        return DefenseObservation('limited')
    return DefenseObservation('observed')


class DefenseEpisode:
    """Suppress repeat notifications, not current anomaly state.

    A combination is notified once until all configured sources match in
    a timely cycle. Uncertain observations never reset the episode.
    A newly affected source combination still produces a notification.
    """
    def __init__(self):
        self._seen=set()

    def update(self,observation):
        if type(observation) is not DefenseObservation:
            raise ValueError('invalid defense observation')
        if observation.status=='observed' and observation.signals==():
            self._seen.clear()
        elif observation.status=='review':
            signals=observation.signals
            if signals not in (('service','policy'),('service','distribution'),
                               ('policy','distribution'),('service','policy','distribution')):
                raise ValueError('invalid defense combination')
            if signals not in self._seen:
                self._seen.add(signals)
                return True
        return False
