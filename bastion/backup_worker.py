"""Explicitly started, single-writer periodic Horizon backup worker."""
from dataclasses import dataclass
from threading import Event, Lock, Thread
from time import monotonic, time
import math
from .horizon import Horizon
from .snapshot_store import SnapshotStore


@dataclass(frozen=True)
class BackupHealth:
    status: str
    generation: int
    successes: int
    active: bool
    worker_alive: bool
    reasons: tuple


class BackupWorker:
    """One lifecycle per worker. A failed publish stops automatic writes."""
    def __init__(self,store,horizon,*,interval=60,stall_after=30,clock=monotonic,wall_clock=time):
        if type(store) is not SnapshotStore or type(horizon) is not Horizon:
            raise ValueError('invalid backup components')
        if any(type(x) not in (int,float) or not math.isfinite(x) or not 0.01<=x<=86400 for x in (interval,stall_after)):
            raise ValueError('invalid backup timing')
        if not callable(clock) or not callable(wall_clock):
            raise ValueError('invalid clocks')
        self._store,self._horizon=store,horizon
        self._interval,self._stall=interval,stall_after
        self._clock,self._wall=clock,wall_clock
        self._lock=Lock()
        self._stop=Event()
        self._thread=None
        self._active_since=None
        self._last=None
        self._generation=self._successes=0
        self._reasons=set()

    def _now(self):
        now=self._clock()
        if type(now) not in (int,float) or not math.isfinite(now) or (self._last is not None and now<self._last):
            raise ValueError('invalid backup clock')
        self._last=now
        return now

    def start(self):
        with self._lock:
            if self._thread is not None or self._stop.is_set():
                raise RuntimeError('backup worker cannot restart')
            self._now()
            self._thread=Thread(target=self._run,name='bastion-horizon-backup',daemon=True)
            self._thread.start()

    def _run(self):
        try:
            while not self._stop.is_set():
                with self._lock:
                    self._active_since=self._now()
                cp=self._store.publish(self._horizon,wall_clock=self._wall)
                with self._lock:
                    self._generation=cp[0]
                    self._successes=min(self._successes+1,2**63-1)
                    self._active_since=None
                if self._stop.wait(self._interval):
                    break
        except Exception:
            with self._lock:
                self._reasons.add('backup_failed')
                self._active_since=None
            self._stop.set()

    def health(self):
        with self._lock:
            try:
                now=self._now()
                if self._active_since is not None and now-self._active_since>=self._stall:
                    self._reasons.add('backup_stalled')
            except Exception:
                self._reasons.add('clock_invalid')
            alive=self._thread is not None and self._thread.is_alive()
            if self._thread is not None and not alive and not self._stop.is_set():
                self._reasons.add('worker_exited')
            if self._reasons:
                status='degraded'
            elif self._thread is None:
                status='stopped' if self._stop.is_set() else 'not_started'
            elif self._stop.is_set():
                status='stopping' if alive else 'stopped'
            else:
                status='healthy' if self._successes else 'starting'
            return BackupHealth(status,self._generation,self._successes,
                                self._active_since is not None,alive,tuple(sorted(self._reasons)))

    def close(self,timeout=1):
        """Stop scheduling; do not cancel a publication already in progress."""
        if type(timeout) not in (int,float) or not math.isfinite(timeout) or not 0<=timeout<=10:
            raise ValueError('invalid timeout')
        with self._lock:
            self._stop.set()
            thread=self._thread
        if thread is not None:
            thread.join(timeout)
            return not thread.is_alive()
        return True
