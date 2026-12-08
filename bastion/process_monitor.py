"""Bounded periodic process observation with explicit visibility loss.

No process enforcement, identity join, malware classification, or network.
A blocked native query cannot be cancelled safely by a Python thread.
"""
from collections import deque
from dataclasses import dataclass
from math import isfinite
from threading import Event, Lock, Thread
from time import monotonic
from .process_changes import ProcessChanges
from .windows_process_sensor import inventory, MAX_PROCESSES


@dataclass(frozen=True)
class MonitorReport:
    status: str
    batches: tuple
    samples: int


class ProcessMonitor:
    def __init__(self, *, interval=1, max_gap=10, capacity=MAX_PROCESSES,
                 max_batches=32, max_pending=16384, source=None, observation_clock=monotonic):
        if (type(interval) not in (int, float) or not isfinite(interval)
                or not .01 <= interval <= 60
                or type(max_gap) not in (int, float) or not isfinite(max_gap)
                or not interval < max_gap <= 300
                or type(max_batches) is not int or not 1 <= max_batches <= 128
                or type(max_pending) is not int or not 1 <= max_pending <= 16384
                or (source is not None and not callable(source))):
            raise ValueError('invalid monitoring policy')
        self._tracker = ProcessChanges(capacity=capacity, max_gap=max_gap, clock=observation_clock)
        self._observation_clock = observation_clock
        self._source = source if source is not None else lambda: inventory(capacity=capacity)
        self._interval, self._gap = interval, max_gap
        self._max_batches, self._max_pending = max_batches, max_pending
        self._queue, self._pending = deque(), 0
        self._lock, self._stop = Lock(), Event()
        self._thread = self._watchdog = None
        self._status, self._last, self._samples = 'new', None, 0

    @property
    def observation_clock(self):
        return self._observation_clock

    def _fail(self, reason):
        # Caller holds lock. Keep accepted batches but never imply completeness.
        if self._status in ('new', 'starting', 'healthy', 'stopped'):
            self._status = reason
        self._stop.set()

    def start(self):
        with self._lock:
            if self._thread is not None or self._stop.is_set():
                raise RuntimeError('monitor cannot restart')
            self._status, self._last = 'starting', monotonic()
            try:
                self._thread = Thread(target=self._run, name='bastion-process-monitor', daemon=True)
                self._thread.start()
                self._watchdog = Thread(target=self._watch, name='bastion-process-watchdog', daemon=True)
                self._watchdog.start()
            except BaseException:
                # Retain any successfully started worker for bounded cleanup.
                self._fail('source_unavailable')
                raise

    def _run(self):
        try:
            while not self._stop.is_set():
                samples = self._source()
                result = self._tracker.observe(samples)
                with self._lock:
                    if self._stop.is_set():
                        return
                    if result.status not in ('baseline', 'observed'):
                        self._fail(result.status)
                        return
                    now = monotonic()
                    if now - self._last > self._gap:
                        self._fail('sample_gap')
                        return
                    size = len(result.appeared) + len(result.disappeared) + len(result.changed)
                    if size:
                        if (len(self._queue) >= self._max_batches
                                or self._pending + size > self._max_pending):
                            self._fail('delivery_capacity')
                            return
                        self._queue.append(result)
                        self._pending += size
                    self._last = now
                    self._samples = min(self._samples + 1, 2**63-1)
                    self._status = 'healthy'
                self._stop.wait(self._interval)
        except BaseException:
            with self._lock:
                if not self._stop.is_set():
                    self._fail('source_unavailable')
        finally:
            self._stop.set()

    def _watch(self):
        """Latch loss of coverage even when no consumer calls drain."""
        cadence=min(self._interval,self._gap/4,1)
        try:
            while not self._stop.wait(cadence):
                with self._lock:
                    if self._stop.is_set():
                        return
                    if self._status in ('starting','healthy'):
                        if monotonic()-self._last>self._gap:
                            self._fail('sample_gap')
                            return
                        if not self._thread.is_alive():
                            self._fail('source_unavailable')
                            return
        except BaseException:
            with self._lock:
                if not self._stop.is_set():
                    self._fail('source_unavailable')

    def drain(self):
        """Return accepted changes once, along with current visibility status."""
        with self._lock:
            if self._status in ('starting', 'healthy'):
                if monotonic() - self._last > self._gap:
                    self._fail('sample_gap')
                elif self._thread is not None and not self._thread.is_alive() and not self._stop.is_set():
                    self._fail('source_unavailable')
            result = MonitorReport(self._status, tuple(self._queue), self._samples)
            self._queue.clear()
            self._pending = 0
            return result

    def close(self, timeout=1):
        if type(timeout) not in (int, float) or not isfinite(timeout) or not 0 <= timeout <= 10:
            raise ValueError('invalid close timeout')
        self._stop.set()
        with self._lock:
            threads = (self._thread,self._watchdog)
        deadline=monotonic()+timeout
        for thread in threads:
            if thread is not None and thread.ident is not None:
                thread.join(max(0,deadline-monotonic()))
        if any(thread is not None and thread.is_alive() for thread in threads):
            with self._lock:
                self._fail('stop_timeout')
            return False
        with self._lock:
            if self._status in ('new', 'starting', 'healthy'):
                self._status = 'stopped'
        return True
