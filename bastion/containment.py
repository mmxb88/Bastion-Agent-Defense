"""Process-local, operator-approved containment; trusted callers only."""
from dataclasses import dataclass
from threading import Lock
from time import monotonic
import math


def _identifier(value):
    return type(value) is str and 0 < len(value) <= 128 and value.isprintable() and bool(value.strip())


@dataclass(frozen=True)
class Scope:
    asset: str
    actor: str

    def __post_init__(self):
        if not _identifier(self.asset) or not _identifier(self.actor):
            raise ValueError('invalid scope')


@dataclass(frozen=True)
class Result:
    status: str
    revision: int = 0
    expires: float = 0.0


class Containment:
    """Exact scopes only. Authentication and authorization are external."""
    def __init__(self, *, protected_actors=(), protected_assets=(), capacity=256,
                 max_ttl=300, clock=monotonic):
        if type(capacity) is not int or not 1 <= capacity <= 4096:
            raise ValueError('invalid capacity')
        if type(max_ttl) is not int or not 1 <= max_ttl <= 3600:
            raise ValueError('invalid maximum TTL')
        self._protected_actors = frozenset(protected_actors)
        self._protected_assets = frozenset(protected_assets)
        if not all(_identifier(x) for x in self._protected_actors | self._protected_assets):
            raise ValueError('invalid protected identity')
        self._capacity, self._max_ttl, self._clock = capacity, max_ttl, clock
        self._active = {}
        self._revision = 0
        self._last = float('-inf')
        self._lock = Lock()

    def _now(self):
        now = self._clock()
        if type(now) not in (int, float) or not math.isfinite(now) or now < self._last:
            return None
        self._last = now
        for scope, entry in list(self._active.items()):
            if entry.expires <= now:
                del self._active[scope]
        return now

    def approve(self, scope, ttl, *, approval_id):
        """Called only after a trusted operator authorizes this exact scope."""
        if type(scope) is not Scope or type(ttl) is not int or not 1 <= ttl <= self._max_ttl or not _identifier(approval_id):
            return Result('invalid')
        if scope.actor in self._protected_actors or scope.asset in self._protected_assets:
            return Result('protected')
        with self._lock:
            now = self._now()
            if now is None:
                return Result('unavailable')
            if scope in self._active:
                return Result('already_active')
            if len(self._active) >= self._capacity:
                return Result('capacity')
            self._revision += 1
            entry = Result('contained', self._revision, now + ttl)
            self._active[scope] = entry
            return entry

    def check(self, scope):
        if type(scope) is not Scope:
            return Result('invalid')
        with self._lock:
            if self._now() is None:
                return Result('unavailable')
            return self._active.get(scope, Result('clear'))

    def revoke(self, scope, *, revision):
        """Stale revocation requests cannot remove a newer decision."""
        if type(scope) is not Scope or type(revision) is not int or revision < 1:
            return Result('invalid')
        with self._lock:
            entry = self._active.get(scope)
            if entry is None or entry.revision != revision:
                return Result('not_current')
            del self._active[scope]
            return Result('revoked', revision)
