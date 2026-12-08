"""Bounded snapshot differences, not authenticated process lifecycle events."""
from dataclasses import dataclass
from math import isfinite
from threading import Lock
from time import monotonic
from .windows_process_sensor import MAX_PROCESSES, ProcessSample


@dataclass(frozen=True)
class Changes:
    status: str
    appeared: tuple = ()
    disappeared: tuple = ()
    changed: tuple = ()
    elapsed: float = 0.0
    observed_at: float | None = None


class ProcessChanges:
    """Single source; gaps and invalid samples latch visibility uncertainty.

    First sample establishes a baseline, not a burst of launches. PID reuse
    with identical metadata and activity between polls are unobservable.
    A changed tuple never asserts that either process is malicious.
    """
    def __init__(self, *, capacity=MAX_PROCESSES, max_gap=10, clock=monotonic):
        if (type(capacity) is not int or not 1 <= capacity <= MAX_PROCESSES
                or type(max_gap) not in (int, float) or not isfinite(max_gap)
                or not 0 < max_gap <= 300 or not callable(clock)):
            raise ValueError('invalid snapshot policy')
        self._capacity, self._max_gap, self._clock = capacity, max_gap, clock
        self._last = self._baseline = self._fault = None
        self._lock = Lock()

    def unavailable(self):
        with self._lock:
            self._fault = self._fault or 'source_unavailable'
            return Changes(self._fault)

    def observe(self, samples):
        with self._lock:
            if self._fault is not None:
                return Changes(self._fault)
            if (type(samples) is not tuple or not 1 <= len(samples) <= self._capacity
                    or any(type(s) is not ProcessSample for s in samples)):
                self._fault = 'invalid_snapshot'
                return Changes(self._fault)
            current = {s.pid: s for s in samples}
            if len(current) != len(samples):
                self._fault = 'invalid_snapshot'
                return Changes(self._fault)
            try:
                now = self._clock()
                if (type(now) not in (int, float) or not isfinite(now)
                        or now < 0 or (self._last is not None and now < self._last)):
                    raise ValueError('invalid clock')
            except Exception:
                self._fault = 'clock_invalid'
                return Changes(self._fault)
            if self._baseline is None:
                self._baseline, self._last = current, now
                return Changes('baseline', observed_at=now)
            elapsed = now - self._last
            if elapsed > self._max_gap:
                self._fault = 'sample_gap'
                return Changes(self._fault)
            old = self._baseline
            appeared = tuple(current[p] for p in sorted(current.keys() - old.keys()))
            disappeared = tuple(old[p] for p in sorted(old.keys() - current.keys()))
            changed = tuple((old[p], current[p]) for p in sorted(old.keys() & current.keys())
                            if old[p] != current[p])
            self._baseline, self._last = current, now
            return Changes('observed', appeared, disappeared, changed, elapsed, now)
