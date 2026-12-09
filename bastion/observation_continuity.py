"""Volatile, read-only observation continuity; not a watchdog or signed evidence."""
from dataclasses import dataclass
from math import isfinite
from .windows_endpoint_observer import Observation, Status, _valid_service


@dataclass(frozen=True)
class Continuity:
    current: str
    last_interruption: str | None
    interruptions: int


class ContinuityTracker:
    """One observer session, one caller. Never infer coverage between samples."""
    def __init__(self, *, max_gap=15):
        if type(max_gap) not in (int,float) or not isfinite(max_gap) or max_gap<=0:
            raise ValueError('invalid observation gap')
        self._max_gap=max_gap
        self._last=None
        self._pid=None
        self._observed_high=None
        self._sequence_high=None
        self._current='not_observed'
        self._last_fault=None
        self._count=0

    def update(self, result, now):
        reason=None
        if (type(now) not in (int,float) or not isfinite(now) or now<0
                or (self._last is not None and now<self._last)):
            reason='clock_uncertain'
        elif self._last is not None and now-self._last>=self._max_gap:
            reason='observation_gap'
        if type(now) in (int,float) and isfinite(now) and now>=0 and (self._last is None or now>=self._last):
            self._last=now
        if type(result) is not Observation or not _valid_service(result.service):
            reason=reason or 'service_uncertain'
        elif result.service.state!='running':
            reason=reason or ('service_not_running' if result.service.state not in ('unavailable','changing') else 'service_uncertain')
        elif result.service.win32_exit or result.service.specific_exit:
            reason=reason or 'service_uncertain'
        elif self._pid is not None and result.service.pid!=self._pid:
            reason=reason or 'service_identity_changed'
        elif result.freshness!='recent_unverified':
            reason=reason or 'snapshot_unavailable_or_stale'
        if (type(result) is Observation and _valid_service(result.service)
                and result.service.state=='running'
                and not result.service.win32_exit and not result.service.specific_exit):
            self._pid=result.service.pid
        # A recent wall-clock timestamp alone cannot exclude replay. Retain
        # high-water marks within this observer session, even across PID
        # changes. An explicit new session is required after legitimate reset.
        if (type(result) is Observation and _valid_service(result.service)
                and result.service.state=='running'
                and not result.service.win32_exit and not result.service.specific_exit
                and result.freshness=='recent_unverified'):
            status=result.status
            if (type(status) is not Status or type(status.observed) is not int
                    or not 0<=status.observed<2**53
                    or type(status.sequence) is not int or not 0<=status.sequence<2**63
                    or status.evidence not in ('verified','retained','unchanged','unavailable')):
                reason=reason or 'snapshot_unavailable_or_stale'
            elif self._observed_high is not None and status.observed<self._observed_high:
                reason=reason or 'snapshot_timestamp_regressed'
            elif (status.evidence!='unavailable' and self._sequence_high is not None
                    and status.sequence<self._sequence_high):
                reason=reason or 'evidence_sequence_regressed'
            elif reason is None:
                self._observed_high=status.observed
                if status.evidence!='unavailable':
                    self._sequence_high=status.sequence
        if reason is not None:
            if self._current!=reason:
                self._count+=1
            self._current=self._last_fault=reason
        else:
            self._current='recent_unverified'
        return Continuity(self._current,self._last_fault,self._count)
