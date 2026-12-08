"""Read-only asset-level authentication review; no attribution or enforcement.

Newest-first snapshots must overlap while the source is populated. A full
snapshot at startup is incomplete history, not proof of continuous coverage.
Faults latch until a new session. Thresholds are review hints, not attack proof.
"""
from dataclasses import dataclass
from datetime import datetime
from math import isfinite
from threading import Lock
from time import time
from .windows_security_log import AuthenticationEvent,SecuritySnapshot,_TIME,read_authentication_snapshot


@dataclass(frozen=True)
class AuthenticationReview:
    visibility: str
    priority: str='undetermined'
    failures: int=0
    successes: int=0


class AuthenticationMonitor:
    def __init__(self,*,limit=32,window=60,threshold=5,clock=time,
                 source=read_authentication_snapshot):
        if (type(limit) is not int or not 1<=limit<=64
                or type(window) is not int or not 1<=window<=600
                or type(threshold) is not int or not 1<=threshold<=256
                or not callable(clock) or not callable(source)):
            raise ValueError('invalid authentication monitor policy')
        self._limit,self._window,self._threshold=limit,window,threshold
        self._clock,self._source=clock,source
        self._previous=None
        self._events={}
        self._last=None
        self._fault=False
        self._lock=Lock()

    def poll(self):
        with self._lock:
            if self._fault:
                return AuthenticationReview('degraded')
            try:
                return self._poll()
            except Exception:
                self._fault=True
                return AuthenticationReview('degraded')

    def _poll(self):
        before=self._clock()
        if type(before) not in (int,float) or not isfinite(before):
            raise ValueError('invalid clock')
        snap=self._source(limit=self._limit)
        now=self._clock()
        if (type(now) not in (int,float) or not isfinite(now)
                or now<before or now-before>self._window
                or self._last is not None and (before<self._last or now-self._last>self._window)):
            raise ValueError('clock discontinuity')
        if (type(snap) is not SecuritySnapshot or snap.status!='ok'
                or type(snap.events) is not tuple or len(snap.events)>self._limit
                or type(snap.limit_reached) is not bool
                or snap.limit_reached!=(len(snap.events)==self._limit)):
            raise ValueError('snapshot unavailable')
        current={}
        last_id=2**64
        for e in snap.events:
            if (type(e) is not AuthenticationEvent or type(e.record_id) is not int
                    or not 0<e.record_id<last_id or type(e.event_id) is not int
                    or e.event_id not in (4624,4625) or type(e.occurred_utc) is not str
                    or not _TIME.fullmatch(e.occurred_utc)):
                raise ValueError('invalid record')
            stamp=datetime.fromisoformat(e.occurred_utc.replace('Z','+00:00')).timestamp()
            if stamp>now:
                raise ValueError('future record')
            current[e.record_id]=(e,stamp)
            last_id=e.record_id
        if self._previous:
            overlap=current.keys() & self._previous.keys()
            if not overlap or any(current[k]!=self._previous[k] for k in overlap):
                raise ValueError('snapshot continuity uncertain')
            old_max=max(self._previous)
            if max(current)<old_max or any(k<=old_max and k not in self._previous for k in current):
                raise ValueError('record sequence changed')
            # Previously observed records may only disappear from the oldest end.
            if any(k>=min(current) and k not in current for k in self._previous):
                raise ValueError('record disappeared')
        self._events={k:v for k,v in self._events.items() if v[1]>now-self._window}
        for k,v in current.items():
            if v[1]>now-self._window:
                self._events[k]=v
        if len(self._events)>4096:
            raise ValueError('review capacity exceeded')
        # No claim of complete history: even overlap does not prove log integrity.
        self._previous=current
        self._last=now
        failures=sum(e.event_id==4625 for e,_ in self._events.values())
        successes=len(self._events)-failures
        return AuthenticationReview('limited','review' if failures>=self._threshold
                                    else 'undetermined',failures,successes)
