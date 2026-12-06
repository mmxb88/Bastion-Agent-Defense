"""Bounded asynchronous delivery of confirmed denials, observation only."""
from collections import deque
from threading import Condition, Thread
from time import time
import math
from .containment import Scope
from .denial_collector import DenialCollector
from .incident_journal import IncidentJournal


class QueuedDenials:
    def __init__(self, collector, *, capacity=128, journal=None):
        if type(collector) is not DenialCollector or type(capacity) is not int or not 1 <= capacity <= 4096:
            raise ValueError('invalid queue configuration')
        if journal is not None and type(journal) is not IncidentJournal:
            raise ValueError('invalid incident journal')
        self._journal = journal
        self._collector, self._capacity = collector, capacity
        self._cv, self._queue = Condition(), deque()
        self._closed = self._active = False
        self._counts = dict(enqueued=0, dropped=0, completed=0, worker_errors=0)
        self._worker = Thread(target=self._run, daemon=True, name='bastion-denials')
        self._worker.start()

    def _count(self, name):
        self._counts[name] = min(self._counts[name] + 1, 2**63 - 1)

    def record(self, scope):
        issued = int(time())
        with self._cv:
            if self._closed or not self._worker.is_alive() or type(scope) is not Scope or len(self._queue) >= self._capacity:
                self._count('dropped')
                return
            self._queue.append((scope, issued))
            self._count('enqueued')
            self._cv.notify()

    def _run(self):
        while True:
            with self._cv:
                self._cv.wait_for(lambda: self._queue or self._closed)
                if not self._queue:
                    return
                scope, issued = self._queue.popleft()
                self._active = True
            try:
                if self._journal is not None:
                    try:
                        self._journal.record(scope, issued=issued)
                    except Exception:
                        with self._cv:
                            self._count('worker_errors')
                self._collector.record(scope, issued=issued)
            except Exception:
                with self._cv:
                    self._count('worker_errors')
            finally:
                with self._cv:
                    self._active = False
                    self._count('completed')
                    self._cv.notify_all()

    def snapshot(self):
        with self._cv:
            return dict(self._counts, pending=len(self._queue), active=int(self._active),
                        closed=self._closed, worker_alive=self._worker.is_alive())

    def close(self, timeout=1):
        """Stop accepting, drain pending work, report whether worker exited."""
        if type(timeout) not in (int, float) or not math.isfinite(timeout) or not 0 <= timeout <= 10:
            raise ValueError('invalid timeout')
        with self._cv:
            self._closed = True
            self._cv.notify_all()
        self._worker.join(timeout)
        return not self._worker.is_alive()
