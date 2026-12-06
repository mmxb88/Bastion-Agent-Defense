"""Explicitly polled, bounded restart policy for a supervisor-owned child."""
from dataclasses import dataclass
from subprocess import Popen
from threading import Lock
from time import monotonic
import math
from .supervisor import Health
from .restart_budget import RestartBudget
from .restart_latch import RestartLatch


@dataclass(frozen=True)
class RestartStatus:
    status: str
    attempts: int
    pid: int
    reason: str | None = None


def _child(process,port):
    if not isinstance(process,Popen) or type(port) is not int or not 1<=port<=65535:
        raise ValueError('invalid child')


class RestartSupervisor:
    """Never terminate a live child or reset evidence. One owner and lifetime."""
    def __init__(self,process,port,*,spawn,preflight,probe,max_restarts=3,cooldown=5,clock=monotonic,budget=None,latch=None):
        _child(process,port)
        if type(max_restarts) is not int or not 0<=max_restarts<=10:
            raise ValueError('invalid restart budget')
        if type(cooldown) not in (int,float) or not math.isfinite(cooldown) or not 0<=cooldown<=3600:
            raise ValueError('invalid cooldown')
        if not all(callable(f) for f in (spawn,preflight,probe,clock)):
            raise ValueError('invalid callbacks')
        self._process,self._port=process,port
        self._spawn,self._preflight,self._probe=spawn,preflight,probe
        self._limit,self._cooldown,self._clock=max_restarts,cooldown,clock
        if budget is not None and (type(budget) is not RestartBudget or budget._limit!=max_restarts):
            raise ValueError('invalid persistent budget')
        self._budget=budget
        self._attempts=0 if budget is None else budget.read()
        self._last=self._exited_at=None
        if latch is not None and type(latch) is not RestartLatch:
            raise ValueError('invalid persistent latch')
        if latch is not None and budget is not None:
            if latch._store._instance!=budget._store._instance or latch._store._key==budget._store._key:
                raise ValueError('latch and budget require matching instance and distinct keys')
        self._latch=latch
        self._fault=None if latch is None else latch.read()
        self._closed=False
        self._lock=Lock()

    def _result(self,status,reason=None):
        return RestartStatus(status,self._attempts,self._process.pid,reason)

    def _block(self,reason):
        self._fault=reason
        if self._latch is not None:
            try:
                self._fault=self._latch.trip(reason)
            except Exception:
                self._fault='fault_persistence_failed'
        return self._result('blocked',self._fault)

    def sample(self):
        with self._lock:
            if self._closed:
                return self._result('stopped')
            if self._fault:
                return self._result('blocked',self._fault)
            try:
                if self._latch is not None:
                    reason=self._latch.read()
                    if reason is not None:
                        self._fault=reason
                        return self._result('blocked',reason)
                if self._budget is not None and self._budget.read()!=self._attempts:
                    return self._block('restart_budget_changed')
                now=self._clock()
                if type(now) not in (int,float) or not math.isfinite(now) or (self._last is not None and now<self._last):
                    return self._block('clock_invalid')
                self._last=now
                if self._process.poll() is None:
                    health=self._probe(self._process,self._port)
                    if type(health) is not Health:
                        return self._block('invalid_probe')
                    if self._process.poll() is None:
                        if health.status=='healthy':
                            return self._result('healthy')
                        # Never kill/restart a live but unhealthy service.
                        # Require an operator on authentication or readiness failure.
                        return self._block('live_child_unhealthy')
                if self._attempts>=self._limit:
                    return self._block('restart_budget_exhausted')
                if self._exited_at is None:
                    self._exited_at=now
                if now-self._exited_at<self._cooldown:
                    return self._result('waiting','cooldown')
                if self._preflight() is not True:
                    return self._block('preflight_rejected')
                if self._budget is not None and self._budget.reserve(self._attempts) is not True:
                    return self._block('restart_reservation_rejected')
                self._attempts+=1
                if self._latch is not None:
                    reason=self._latch.read()
                    if reason is not None:
                        self._fault=reason
                        return self._result('blocked',reason)
                process,port=self._spawn()
                _child(process,port)
                if process is self._process:
                    return self._block('invalid_replacement')
                self._process,self._port=process,port
                self._exited_at=None
                if process.poll() is not None:
                    return self._block('replacement_exited')
                health=self._probe(process,port)
                if type(health) is not Health or health.status!='healthy' or process.poll() is not None:
                    return self._block('replacement_unhealthy')
                return self._result('restarted')
            except Exception:
                return self._block('supervision_failed')

    def close(self):
        """Disable supervision; caller retains responsibility for child cleanup."""
        with self._lock:
            self._closed=True
            return self._process
