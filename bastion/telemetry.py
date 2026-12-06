"""Authenticated, bounded, observation-only telemetry admission."""
from dataclasses import dataclass, field
import hmac
import json
import math
from threading import Lock
from time import time
from .containment import _identifier
from .correlation import Correlator, Event, KINDS, Observation
from .triage import priority
from .horizon import Horizon, HorizonObservation


@dataclass(frozen=True)
class Collector:
    key: bytes = field(repr=False)
    assets: frozenset
    kinds: frozenset

    def __post_init__(self):
        if type(self.key) is not bytes or len(self.key) < 32:
            raise ValueError('invalid key')
        if type(self.assets) is not frozenset or not 1 <= len(self.assets) <= 128 or not all(_identifier(a) for a in self.assets):
            raise ValueError('invalid assets')
        if type(self.kinds) is not frozenset or not self.kinds or not self.kinds <= KINDS:
            raise ValueError('invalid kinds')


@dataclass(frozen=True)
class Envelope:
    collector: str
    audience: str
    event_id: str
    issued: int
    event: Event

    def payload(self):
        if not all(_identifier(v) for v in (self.collector, self.audience, self.event_id)) or type(self.issued) is not int or not 0 <= self.issued < 2**53:
            raise ValueError('invalid envelope')
        e = self.event
        if type(e) is not Event or not _identifier(e.asset) or not _identifier(e.actor) or type(e.kind) is not str or e.kind not in KINDS:
            raise ValueError('invalid event')
        return json.dumps(['bastion-telemetry-v1', self.collector, self.audience, self.event_id, self.issued, e.asset, e.actor, e.kind], ensure_ascii=True, separators=(',', ':')).encode('ascii')


def sign(envelope, key):
    return hmac.digest(key, envelope.payload(), 'sha256')


@dataclass(frozen=True)
class Admission:
    status: str
    observation: Observation | None = None
    tier: str | None = None
    horizon: HorizonObservation | None = None


class Telemetry:
    def __init__(self, correlator, collectors, *, audience, window=30, per_collector=256, clock=time, horizon=None):
        if horizon is not None and type(horizon) is not Horizon:
            raise ValueError('invalid horizon')
        self._horizon = horizon
        self._keys = dict(collectors)
        if type(correlator) is not Correlator or not _identifier(audience) or not 1 <= len(self._keys) <= 128 or not all(_identifier(k) and type(v) is Collector for k, v in self._keys.items()):
            raise ValueError('invalid configuration')
        if type(window) is not int or not 1 <= window <= 300 or type(per_collector) is not int or not 1 <= per_collector <= 4096:
            raise ValueError('invalid limits')
        self._correlator, self._audience, self._clock = correlator, audience, clock
        self._window, self._limit = window, per_collector
        self._seen = {k: {} for k in self._keys}
        self._high = float('-inf')
        self._lock = Lock()

    def ingest(self, envelope, tag):
        if type(envelope) is not Envelope or type(tag) is not bytes or len(tag) != 32:
            return Admission('invalid')
        try:
            payload = envelope.payload()
        except ValueError:
            return Admission('invalid')
        key = self._keys.get(envelope.collector)
        if key is None or not hmac.compare_digest(tag, hmac.digest(key.key, payload, 'sha256')):
            return Admission('unauthorized')
        if envelope.audience != self._audience or envelope.event.asset not in key.assets or envelope.event.kind not in key.kinds:
            return Admission('unauthorized')
        with self._lock:
            now = self._clock()
            if type(now) not in (int, float) or not math.isfinite(now) or now < self._high:
                return Admission('clock_invalid', tier='visibility_degraded')
            self._high = now
            if not envelope.issued <= now < envelope.issued + self._window:
                return Admission('stale_or_future')
            seen = self._seen[envelope.collector]
            # Event IDs must not be reused while any admissible signed copy exists.
            for event_id in list(seen):
                if seen[event_id] <= now:
                    del seen[event_id]
            if envelope.event_id in seen:
                return Admission('duplicate')
            if len(seen) >= self._limit:
                return Admission('collector_capacity', tier='visibility_degraded')
            seen[envelope.event_id] = now + self._window
            try:
                result = self._correlator.observe(envelope.event)
            except Exception:
                return Admission('correlation_unavailable', tier='visibility_degraded')
            tier = priority(result)
            extended = None
            if self._horizon is not None:
                try:
                    extended = self._horizon.observe(envelope.event)
                except Exception:
                    extended = HorizonObservation(False, 'horizon_unavailable')
                if tier == 'routine':
                    if not extended.accepted:
                        tier = 'visibility_degraded'
                    elif extended.signals:
                        tier = 'review'
            return Admission('observed' if result.accepted else 'correlation_rejected', result, tier, extended)
