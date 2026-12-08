"""Single-asset review of process activity and authenticated security events.

Co-occurrence is not causal attribution. Asset-to-host mapping is trusted
deployment configuration; process observations are never signed in as
authentication failures, egress denials or other security events.
"""
from collections import deque
from dataclasses import dataclass
from math import isfinite
from threading import Lock
from time import monotonic, time
from .containment import _identifier
from .correlation import Config, Correlator, Event
from .telemetry import Collector, Envelope, Telemetry, Admission
from .process_monitor import ProcessMonitor
from .process_behavior import ProcessBehavior, Assessment


@dataclass(frozen=True)
class Review:
    status: str
    process: Assessment | None = None
    security_kinds: tuple = ()
    security_events: int = 0
    signals: tuple = ()
    security_tier: str = 'routine'


class ProcessReview:
    """One trusted owner, one monitor, no automatic enforcement or network."""
    def __init__(self, asset, collectors, *, audience, monitor, window=30,
                 capacity=256, burst=20, parent_burst=10, churn=20,
                 clock=None, wall_clock=time):
        if type(monitor) is ProcessMonitor and clock is None:
            clock = monitor.observation_clock
        if (not _identifier(asset) or not _identifier(audience)
                or type(monitor) is not ProcessMonitor
                or type(window) is not int or not 1 <= window <= 300
                or type(capacity) is not int or not 1 <= capacity <= 4096
                or not callable(clock) or not callable(wall_clock)
                or clock is not monitor.observation_clock
                or type(collectors) is not dict or not collectors
                or any(type(c) is not Collector or c.assets != frozenset({asset})
                       for c in collectors.values())):
            raise ValueError('invalid single-asset review policy')
        self._monitor = monitor
        self._behavior = ProcessBehavior(window=window, burst=burst,
            parent_burst=parent_burst, churn=churn, clock=clock)
        self._telemetry = Telemetry(Correlator(Config(window=window),clock=clock),
            collectors,audience=audience,window=window,clock=wall_clock)
        self._asset, self._window, self._capacity = asset,window,capacity
        self._clock, self._last = clock,None
        self._recent, self._fault = deque(),None
        self._lock = Lock()
        self._started = False
        self._closed = False

    def _now(self):
        now = self._clock()
        if (type(now) not in (int,float) or not isfinite(now) or now < 0
                or (self._last is not None and now < self._last)):
            raise ValueError('invalid review clock')
        self._last = now
        while self._recent and self._recent[0][0] <= now-self._window:
            self._recent.popleft()
        return now

    def start(self):
        with self._lock:
            if self._started or self._closed:
                raise RuntimeError('review cannot restart')
            self._monitor.start()
            self._started = True

    def ingest(self, envelope, tag):
        with self._lock:
            if not self._started or self._closed or self._fault:
                return Admission('review_unavailable')
            if (type(envelope) is not Envelope or type(envelope.event) is not Event
                    or envelope.event.asset != self._asset):
                return Admission('unauthorized')
            # Verify first; forged/duplicate/out-of-scope events cannot become signals.
            try:
                result = self._telemetry.ingest(envelope,tag)
            except Exception:
                self._fault = 'security_visibility_uncertain'
                return Admission('review_unavailable',tier='visibility_degraded')
            if result.tier == 'visibility_degraded':
                self._fault = 'security_visibility_uncertain'
                return result
            if result.status != 'observed':
                return result
            try:
                now = self._now()
            except Exception:
                self._fault = 'clock_invalid'
                return Admission('review_unavailable',tier='visibility_degraded')
            if len(self._recent) >= self._capacity:
                self._fault = 'review_capacity'
                return Admission('review_unavailable',tier='visibility_degraded')
            self._recent.append((now,envelope.event.kind,result.tier))
            return result

    def _degraded_process(self,process=None):
        # Preserve admitted alerts only while their observation clock is valid.
        try:
            self._now()
        except Exception:
            self._fault='clock_invalid'
            return Review(self._fault,process)
        kinds=tuple(sorted({kind for _,kind,_ in self._recent}))
        tiers={tier for _,_,tier in self._recent}
        tier=('urgent_review' if 'urgent_review' in tiers else
              'review' if 'review' in tiers else 'routine')
        return Review(self._fault,process,kinds,len(self._recent),(),tier)

    def poll(self):
        with self._lock:
            if self._fault:
                if self._fault=='process_visibility_uncertain':
                    return self._degraded_process()
                return Review(self._fault)
            if self._closed:
                return Review('stopped')
            if not self._started:
                return Review('new')
            try:
                self._now()
                process = self._behavior.consume(self._monitor.drain())
            except Exception:
                self._fault = 'review_unavailable'
                return Review(self._fault)
            if process.status not in ('starting','routine','review'):
                self._fault = 'process_visibility_uncertain'
                return self._degraded_process(process)
            kinds = tuple(sorted({kind for _,kind,_ in self._recent}))
            tiers = {tier for _,_,tier in self._recent}
            security_tier = ('urgent_review' if 'urgent_review' in tiers else
                             'review' if 'review' in tiers else 'routine')
            signals = ('cross_source_cooccurrence',) if process.status == 'review' and kinds else ()
            status = process.status
            if process.status != 'starting':
                if security_tier == 'urgent_review':
                    status = 'urgent_review'
                elif security_tier == 'review' or signals:
                    status = 'review'
            return Review(status,process,kinds,len(self._recent),signals,security_tier)

    def close(self, timeout=1):
        with self._lock:
            self._closed = True
        return self._monitor.close(timeout)
