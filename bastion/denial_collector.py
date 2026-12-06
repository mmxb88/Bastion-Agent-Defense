"""In-process collector of confirmed containment denials; observation only."""
from threading import Lock
from time import time
from uuid import uuid4
from .containment import Scope, _identifier
from .correlation import Event
from .telemetry import Envelope, Telemetry, sign
from .context_telemetry import ContextTelemetry


class DenialCollector:
    def __init__(self, telemetry, key, *, collector, audience, clock=time):
        if type(telemetry) not in (Telemetry, ContextTelemetry) or type(key) is not bytes or len(key) < 32:
            raise ValueError('invalid collector credentials')
        if not _identifier(collector) or not _identifier(audience) or not callable(clock):
            raise ValueError('invalid collector configuration')
        self._telemetry, self._key, self._clock = telemetry, key, clock
        self._collector, self._audience = collector, audience
        self._counts = dict(observed=0, lost=0, review=0, urgent_review=0)
        self._lock = Lock()

    def record(self, scope, *, issued=None):
        """Never change the underlying denial decision on telemetry failure."""
        accepted, tier, horizon_failed = False, None, False
        try:
            if type(scope) is not Scope:
                raise ValueError('invalid scope')
            envelope = Envelope(self._collector, self._audience, uuid4().hex,
                                int(self._clock()) if issued is None else issued, Event(scope.asset, scope.actor, 'access_denied'))
            result = self._telemetry.ingest(envelope, sign(envelope, self._key))
            if type(self._telemetry) is ContextTelemetry:
                result=result.base
            accepted, tier = result.status == 'observed', result.tier
            horizon_failed = result.horizon is not None and not result.horizon.accepted
        except Exception:
            pass
        with self._lock:
            names = ['observed' if accepted else 'lost']
            if accepted and tier in ('review', 'urgent_review'):
                names.append(tier)
            # Optional counter preserves the legacy snapshot shape until a loss occurs.
            if horizon_failed:
                self._counts.setdefault('horizon_lost', 0)
                names.append('horizon_lost')
            for name in names:
                self._counts[name] = min(self._counts[name] + 1, 2**63 - 1)

    def snapshot(self):
        with self._lock:
            return dict(self._counts)
