"""Bounded, local, deterministic request policy. No external calls."""
from collections import deque, OrderedDict
from dataclasses import dataclass
from threading import Lock
from time import monotonic
import math

@dataclass(frozen=True)
class Policy:
    window: float = 30.0
    per_peer: int = 30
    global_limit: int = 600
    max_peers: int = 4096
    deny_methods: tuple = ('TRACE', 'CONNECT')
    def __post_init__(self):
        if not isinstance(self.window, (float, int)) or not math.isfinite(self.window) or self.window <= 0:
            raise ValueError('invalid window')
        for n in (self.per_peer, self.global_limit, self.max_peers):
            if type(n) is not int or n <= 0:
                raise ValueError('invalid policy limit')

@dataclass(frozen=True)
class Decision:
    allow: bool
    reason: str
    status: int

class Engine:
    def __init__(self, policy=Policy(), clock=monotonic):
        self.policy, self.clock = policy, clock
        self._peers = OrderedDict()
        self._global = deque()
        self._lock = Lock()
        self._last = float('-inf')

    def decide(self, peer, method):
        # Peer must come from a trusted transport boundary, not HTTP headers.
        if not isinstance(peer, str) or not peer or len(peer) > 128:
            return Decision(False, 'invalid_peer', 400)
        if not isinstance(method, str) or not method or len(method) > 32:
            return Decision(False, 'invalid_method', 400)
        with self._lock:
            now = self.clock()
            if not math.isfinite(now) or now < self._last:
                return Decision(False, 'clock_invalid', 503)
            self._last = now
            p = self.policy
            cutoff = now - p.window
            while self._global and self._global[0] <= cutoff:
                self._global.popleft()
            while self._peers:
                first = next(iter(self._peers.values()))
                if first[-1] > cutoff:
                    break
                self._peers.popitem(last=False)
            if len(self._global) >= p.global_limit:
                return Decision(False, 'global_rate_limit', 429)
            self._global.append(now)
            q = self._peers.get(peer)
            if q is None:
                if len(self._peers) >= p.max_peers:
                    return Decision(False, 'peer_capacity', 503)
                q = deque()
                self._peers[peer] = q
            while q and q[0] <= cutoff:
                q.popleft()
            if len(q) >= p.per_peer:
                return Decision(False, 'peer_rate_limit', 429)
            q.append(now)
            self._peers.move_to_end(peer)
            if method.upper() in p.deny_methods:
                return Decision(False, 'method_denied', 405)
            return Decision(True, 'policy_allow', 200)
