"""Single-worker periodic inspection of an explicitly selected ActiveGate.

No automatic restart, reset, remote calls or cancellation of admitted work.
A blocked probe cannot be killed safely; close reports whether it joined.
"""
from threading import Event, Lock, Thread
from math import isfinite
from .active_gate import ActiveGate


class ActiveMonitor:
    def __init__(self, gate, *, interval=1.0):
        if type(gate) is not ActiveGate:
            raise ValueError('actual active gate required')
        if type(interval) not in (int, float) or not isfinite(interval) or not .01 <= interval <= 60:
            raise ValueError('invalid monitoring interval')
        self._gate, self._interval = gate, interval
        self._stop = Event()
        self._lock = Lock()
        self._thread = None
        self._status = 'new'

    @property
    def status(self):
        with self._lock:
            return self._status

    def start(self):
        with self._lock:
            if self._thread is not None or self._stop.is_set():
                raise RuntimeError('monitor cannot restart')
            self._status = 'starting'
            self._thread = Thread(target=self._run, name='bastion-active-monitor', daemon=True)
            try:
                self._thread.start()
            except BaseException:
                self._status = 'monitor_failed'
                self._gate.stop_admission()
                self._stop.set()
                raise

    def _run(self):
        try:
            while not self._stop.is_set():
                result = self._gate.inspect()
                if result not in ('checking', 'starting', 'healthy'):
                    with self._lock:
                        self._status = result
                    return
                with self._lock:
                    if result != 'checking':
                        self._status = result
                self._stop.wait(self._interval)
        except BaseException:
            self._gate.stop_admission()
            with self._lock:
                self._status = 'monitor_failed'
        finally:
            # Any exit permanently disables admission for this gate.
            self._gate.stop_admission()
            self._stop.set()

    def close(self, timeout=1.0):
        if type(timeout) not in (int, float) or not isfinite(timeout) or not 0 <= timeout <= 10:
            raise ValueError('invalid close timeout')
        self._gate.stop_admission()
        self._stop.set()
        with self._lock:
            thread = self._thread
        if thread is not None:
            thread.join(timeout)
            if thread.is_alive():
                return False
        with self._lock:
            if self._status in ('new', 'starting', 'healthy'):
                self._status = 'stopped'
        return True
