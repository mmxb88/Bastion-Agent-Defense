"""Authenticated limits for the fixed owned Job Object laboratory.

No caller-supplied executable or PID, no OS-wide restriction. The job is
retained for the same owned worker. Reconciliation occurs on explicit calls,
not autonomously; an expired approval cannot release a job without a call.
Any uncertainty disables further probes until context cleanup.
"""
from contextlib import contextmanager
from threading import Lock
from time import monotonic,time
from .containment import Result
from .process_approval import ProcessApproval
from .windows_owned_job import owned_job_lab
from .windows_process_identity import inspect_identity


class _ControlledJob:
    def __init__(self,job,asset,credentials,*,clock,wall_clock,max_ttl):
        self._job=job
        self._gate=ProcessApproval(asset,inspect_identity(job._child.pid),
            credentials,clock=clock,wall_clock=wall_clock,max_ttl=max_ttl)
        self._restricted=False
        self._fault=False
        self._closed=False
        self._lock=Lock()

    @property
    def scope(self):
        return self._gate.scope

    @property
    def audience(self):
        return self._gate.audience

    def _reconcile(self):
        if self._fault or self._closed:
            return Result('unavailable')
        try:
            decision=self._gate.check()
            if decision.status not in ('eligible','clear'):
                raise RuntimeError('approval uncertain')
            desired=decision.status=='eligible'
            if desired!=self._restricted:
                # Only the private job handle is used; no arbitrary PID action.
                self._job.restrict(desired)
                self._restricted=desired
            return Result('restricted' if desired else 'clear',
                          decision.revision,decision.expires)
        except Exception:
            self._fault=True
            return Result('unavailable')

    def execute(self,command,tag):
        with self._lock:
            if self._fault or self._closed:
                return Result('unavailable')
            try:
                result=self._gate.execute(command,tag)
                if result.status=='eligible':
                    state=self._reconcile()
                    return state if state.status=='restricted' else Result('unavailable')
                if result.status=='revoked':
                    state=self._reconcile()
                    return result if state.status=='clear' else Result('unavailable')
                if result.status in ('unavailable','identity_uncertain'):
                    self._fault=True
                return result
            except Exception:
                self._fault=True
                return Result('unavailable')

    def poll(self):
        with self._lock:
            return self._reconcile()

    def probe(self):
        with self._lock:
            state=self._reconcile()
            if state.status not in ('clear','restricted'):
                return 'unavailable'
            try:
                observed=self._job.probe()
                if observed!=('denied' if state.status=='restricted' else 'allowed'):
                    raise RuntimeError('native behavior inconsistent')
                return observed
            except Exception:
                self._fault=True
                return 'unavailable'

    def _close(self):
        with self._lock:
            self._closed=True
            self._gate.close()


@contextmanager
def controlled_job_lab(asset,credentials,*,clock=monotonic,wall_clock=time,max_ttl=30):
    """Signed operator commands govern a fresh, fixed owned laboratory job."""
    with owned_job_lab() as job:
        session=_ControlledJob(job,asset,credentials,clock=clock,
                              wall_clock=wall_clock,max_ttl=max_ttl)
        try:
            yield session
        finally:
            session._close()
