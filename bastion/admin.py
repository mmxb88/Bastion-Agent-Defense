"""Local authenticated administrative commands; no network listener."""
from dataclasses import dataclass, field
from threading import Lock
from time import time
import hmac
import json
import math
from .containment import Scope, Result, _identifier
from .replay import ReplayStore
from .admin_journal import AdminJournal


@dataclass(frozen=True)
class Command:
    key_id: str
    audience: str
    nonce: str
    operation: str
    scope: Scope
    issued: int
    expires: int
    value: int  # TTL for approve; revision for revoke

    def valid(self):
        return (all(_identifier(v) for v in (self.key_id, self.audience, self.nonce))
                and self.operation in ('approve', 'revoke')
                and type(self.scope) is Scope
                and all(type(v) is int and 0 < v < 2**53
                        for v in (self.issued, self.expires, self.value))
                and self.issued < self.expires)

    def payload(self):
        if not self.valid():
            raise ValueError('invalid command')
        return json.dumps(['bastion-admin-v1', self.key_id, self.audience,
                           self.nonce, self.operation, self.scope.asset,
                           self.scope.actor, self.issued, self.expires, self.value],
                          ensure_ascii=True, separators=(',', ':')).encode('ascii')


@dataclass(frozen=True)
class Credential:
    secret: bytes = field(repr=False)
    assets: frozenset
    operations: frozenset

    def __post_init__(self):
        if type(self.secret) is not bytes or len(self.secret) < 32:
            raise ValueError('invalid secret')
        if type(self.assets) is not frozenset or not self.assets or not all(_identifier(a) for a in self.assets):
            raise ValueError('invalid assets')
        if type(self.operations) is not frozenset or not self.operations or not self.operations <= {'approve', 'revoke'}:
            raise ValueError('invalid operations')


def authenticate(command, secret):
    return hmac.digest(secret, command.payload(), 'sha256')


class Admin:
    def __init__(self, containment, credentials, *, audience, clock=time,
                 capacity=4096, max_validity=60, replay_store=None, journal=None):
        if not _identifier(audience) or type(capacity) is not int or not 1 <= capacity <= 65536 or type(max_validity) is not int or not 1 <= max_validity <= 300:
            raise ValueError('invalid configuration')
        self._keys = dict(credentials)
        if not self._keys or not all(_identifier(k) and type(v) is Credential for k, v in self._keys.items()):
            raise ValueError('invalid credentials')
        self._backend, self._audience, self._clock = containment, audience, clock
        self._capacity, self._max_validity = capacity, max_validity
        if replay_store is not None and (type(replay_store) is not ReplayStore or replay_store.audience != audience or replay_store.capacity != capacity):
            raise ValueError('replay configuration mismatch')
        if journal is not None and type(journal) is not AdminJournal:
            raise ValueError('invalid administrative journal')
        self._journal = journal
        self._replay_store = replay_store
        self._seen = {}
        self._last = float('-inf')
        self._lock = Lock()

    def execute(self, command, tag):
        if type(command) is not Command or not command.valid() or type(tag) is not bytes or len(tag) != 32:
            return Result('invalid')
        key = self._keys.get(command.key_id)
        if key is None or not hmac.compare_digest(authenticate(command, key.secret), tag):
            return Result('unauthorized')
        if command.audience != self._audience or command.scope.asset not in key.assets or command.operation not in key.operations:
            return Result('unauthorized')
        with self._lock:
            now = self._clock()
            if type(now) not in (int, float) or not math.isfinite(now) or now < self._last:
                return Result('unavailable')
            self._last = now
            if command.expires - command.issued > self._max_validity:
                return Result('expired_or_future')
            if self._replay_store is not None:
                try:
                    status = self._replay_store.reserve(command.key_id, command.nonce, command.issued, command.expires, now)
                except Exception:
                    return Result('unavailable')
                if status != 'reserved':
                    return Result(status)
            else:
                if not command.issued <= now < command.expires:
                    return Result('expired_or_future')
                for nonce, expiry in list(self._seen.items()):
                    if expiry <= now:
                        del self._seen[nonce]
                token = (command.key_id, command.nonce)
                if token in self._seen:
                    return Result('replay')
                if len(self._seen) >= self._capacity:
                    return Result('capacity')
                self._seen[token] = command.expires
            def effect():
                try:
                    if command.operation == 'approve':
                        return self._backend.approve(command.scope, command.value, approval_id=command.nonce)
                    return self._backend.revoke(command.scope, revision=command.value)
                except Exception:
                    return Result('unavailable')
            return self._journal.execute(command, effect) if self._journal is not None else effect()
