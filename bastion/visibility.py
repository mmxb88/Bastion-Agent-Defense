"""Passive monitoring of queue and collector snapshots; no enforcement."""
from dataclasses import dataclass
from threading import Lock
from time import monotonic
import math

MAX = 2**63 - 1
QUEUE = ('enqueued', 'dropped', 'completed', 'worker_errors')
SINK = ('observed', 'lost', 'review', 'urgent_review')


@dataclass(frozen=True)
class Visibility:
    status: str
    reasons: tuple = ()


def _counter(value):
    return type(value) is int and 0 <= value <= MAX


class VisibilityMonitor:
    """One instance per queue lifetime; poll from trusted supervisory code."""
    def __init__(self, *, stall_after=10, clock=monotonic):
        if type(stall_after) not in (int, float) or not math.isfinite(stall_after) or not 0 < stall_after <= 3600 or not callable(clock):
            raise ValueError('invalid monitoring configuration')
        self._limit, self._clock = stall_after, clock
        self._last = self._since = self._time = None
        self._latched = set()
        self._lock = Lock()

    def sample(self, queue, sink):
        with self._lock:
            try:
                now = self._clock()
                if type(now) not in (int, float) or not math.isfinite(now) or (self._time is not None and now < self._time):
                    raise ValueError('invalid clock')
                if type(queue) is not dict or type(sink) is not dict:
                    raise ValueError('invalid snapshots')
                values = tuple(queue[k] for k in QUEUE) + tuple(sink[k] for k in SINK) + (sink.get('horizon_lost', 0),)
                pending, active = queue['pending'], queue['active']
                if not all(_counter(v) for v in values) or type(pending) is not int or not 0 <= pending <= 4096 or type(active) is not int or active not in (0, 1):
                    raise ValueError('invalid counts')
                if any(type(queue[k]) is not bool for k in ('closed', 'worker_alive')):
                    raise ValueError('invalid worker state')
                if MAX not in values[:4] and queue['enqueued'] != queue['completed'] + pending + active:
                    raise ValueError('inconsistent queue snapshot')
            except Exception:
                self._latched.add('invalid_snapshot_or_clock')
                return Visibility('degraded', tuple(sorted(self._latched)))
            if self._last is not None and any(a < b for a, b in zip(values, self._last)):
                self._latched.add('counter_reset')
            if MAX in values:
                self._latched.add('counter_saturated')
            if queue['dropped'] or queue['worker_errors'] or sink['lost']:
                self._latched.add('event_loss')
            if sink.get('horizon_lost', 0):
                self._latched.add('horizon_loss')
            if not queue['worker_alive'] and not queue['closed']:
                self._latched.add('worker_exited')
            if not queue['worker_alive'] and (pending or active):
                self._latched.add('undelivered_work')
            if pending or active:
                if self._since is None or self._last is None or values[2] > self._last[2]:
                    self._since = now
                if now - self._since >= self._limit:
                    self._latched.add('delivery_stalled')
            else:
                self._since = None
            self._last, self._time = values, now
            reasons = tuple(sorted(self._latched))
            return Visibility('degraded' if reasons else ('closed' if queue['closed'] else 'healthy'), reasons)
