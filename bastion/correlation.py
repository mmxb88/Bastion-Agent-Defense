"""Bounded, observation-only correlation of trusted security telemetry.
No network access or automatic enforcement. Receipt-time sliding window.
"""
from collections import Counter, deque
from dataclasses import dataclass, field
from threading import Lock
from time import monotonic
import math

KINDS = frozenset({'auth_failure', 'access_denied', 'integrity_alert', 'decoy_access', 'egress_denied'})

@dataclass(frozen=True)
class Config:
    window: float = 120.0
    max_events: int = 8192
    distributed_actors: int = 5
    distributed_events: int = 10
    distinct_kinds: int = 3
    def __post_init__(self):
        if type(self.window) not in (int, float) or not math.isfinite(self.window) or self.window <= 0:
            raise ValueError('invalid window')
        for n in (self.max_events, self.distributed_actors, self.distributed_events, self.distinct_kinds):
            if type(n) is not int or n < 1:
                raise ValueError('invalid threshold')
        if not 2 <= self.distinct_kinds <= len(KINDS) or not 2 <= self.distributed_actors <= self.distributed_events <= self.max_events:
            raise ValueError('inconsistent thresholds')

@dataclass(frozen=True)
class Event:
    asset: str
    actor: str
    kind: str

@dataclass(frozen=True)
class Observation:
    accepted: bool
    reason: str
    signals: tuple = ()
    events: int = 0
    actors: int = 0
    kinds: int = 0

@dataclass
class _Asset:
    actors: Counter = field(default_factory=Counter)
    kinds: Counter = field(default_factory=Counter)
    total: int = 0

class Correlator:
    def __init__(self, config=Config(), clock=monotonic):
        self.config, self.clock = config, clock
        self._events = deque()
        self._assets = {}
        self._last = float('-inf')
        self._lock = Lock()

    @staticmethod
    def _valid(value):
        return type(value) is str and 0 < len(value) <= 128 and value.isprintable() and bool(value.strip())

    def observe(self, event):
        if type(event) is not Event or not self._valid(event.asset) or not self._valid(event.actor) or type(event.kind) is not str or event.kind not in KINDS:
            return Observation(False, 'invalid_event')
        with self._lock:
            now = self.clock()
            if type(now) not in (int, float) or not math.isfinite(now) or now < self._last:
                return Observation(False, 'clock_invalid')
            self._last = now
            c = self.config
            while self._events and self._events[0][0] <= now - c.window:
                _, old = self._events.popleft()
                a = self._assets[old.asset]
                for counter, key in ((a.actors, old.actor), (a.kinds, old.kind)):
                    counter[key] -= 1
                    if counter[key] == 0:
                        del counter[key]
                a.total -= 1
                if not a.total:
                    del self._assets[old.asset]
            if len(self._events) >= c.max_events:
                return Observation(False, 'telemetry_capacity', ('visibility_degraded',))
            self._events.append((now, event))
            a = self._assets.setdefault(event.asset, _Asset())
            a.total += 1
            a.actors[event.actor] += 1
            a.kinds[event.kind] += 1
            signals = []
            if len(a.actors) >= c.distributed_actors and a.total >= c.distributed_events:
                signals.append('distributed_activity')
            if len(a.kinds) >= c.distinct_kinds:
                signals.append('multi_stage_activity')
            if event.kind == 'decoy_access':
                signals.append('decoy_contact')
            return Observation(True, 'observed', tuple(signals), a.total, len(a.actors), len(a.kinds))
