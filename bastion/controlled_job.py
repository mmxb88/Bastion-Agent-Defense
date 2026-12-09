"""Authenticated limits for the fixed owned Job Object laboratory.

No caller-supplied executable or PID, no OS-wide restriction. The job is
retained for the same owned worker. Optional periodic reconciliation uses the
same lock as explicit calls. Any uncertainty latches the session unavailable;
no release is attempted after uncertainty. Polling is not a real-time guarantee.
"""
from contextlib import contextmanager
from math import isfinite
from threading import Event, Lock, Thread
from time import monotonic,time
from .containment import Result
from .job_transition_journal import JobTransitionJournal
from .process_approval import ProcessApproval
from .windows_owned_job import owned_job_lab
from .windows_process_identity import inspect_identity


class _ControlledJob:
    def __init__(self,job,asset,credentials,*,clock,wall_clock,max_ttl,journal=None):
        self._job=job
        self._journal=journal
        self._gate=ProcessApproval(asset,inspect_identity(job._child.pid),
            credentials,clock=clock,wall_clock=wall_clock,max_ttl=max_ttl)
        self._restricted=False
        self._fault=False
        self._closed=False
        self._lock=Lock()
        self._stop=Event()
        self._monitor=None

    def _start_monitor(self,interval):
        if interval is None:
            return
        self._monitor=Thread(target=self._monitor_loop,args=(interval,),
                             name='bastion-owned-job-monitor',daemon=False)
        self._monitor.start()

    def _monitor_loop(self,interval):
        while not self._stop.wait(interval):
            with self._lock:
                if self._stop.is_set():
                    return
                if self._reconcile().status=='unavailable':
                    return

    def status(self):
        """Last reconciled state; does not perform reconciliation or OS calls."""
        with self._lock:
            if self._fault or self._closed:
                return 'unavailable'
            return 'restricted' if self._restricted else 'clear'

    @property
    def scope(self):
        return self._gate.scope

    @property
    def audience(self):
        return self._gate.audience

    def _transition(self,desired):
        def effect():
            self._job.restrict(desired)
            self._job.verify(desired)
            self._restricted=desired
        if self._journal is None:
            effect()
        else:
            self._journal.execute(self.scope,desired,effect)

    def _reconcile(self):
        if self._fault or self._closed:
            return Result('unavailable')
        try:
            self._job.verify(self._restricted)
            decision=self._gate.check()
            if decision.status not in ('eligible','clear'):
                raise RuntimeError('approval uncertain')
            desired=decision.status=='eligible'
            if desired!=self._restricted:
                # Only the private job handle is used; no arbitrary PID action.
                self._transition(desired)
            # A native call can finish after approval expiry. Never report
            # a stale successful restriction. Only a verified clear decision
            # permits restoration of this same private job.
            after=self._gate.check()
            if after.status not in ('eligible','clear'):
                raise RuntimeError('approval uncertain after native operation')
            if desired and after.status=='clear':
                self._transition(False)
                after=self._gate.check()
                if after.status!='clear':
                    raise RuntimeError('restoration decision uncertain')
                desired=False
            elif (after.status=='eligible')!=desired or (
                    desired and (after.revision!=decision.revision or
                                 after.expires!=decision.expires)):
                raise RuntimeError('approval changed during native operation')
            return Result('restricted' if desired else 'clear',
                          after.revision,after.expires)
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
        self._stop.set()
        if self._monitor is not None and self._monitor.ident is not None:
            self._monitor.join()
        with self._lock:
            self._closed=True
            self._gate.close()


@contextmanager
def controlled_job_lab(asset,credentials,*,clock=monotonic,wall_clock=time,
                       max_ttl=30,monitor_interval=None,journal=None):
    """Opt-in periodic reconciliation of a fixed owned laboratory job."""
    if journal is not None and type(journal) is not JobTransitionJournal:
        raise ValueError('invalid transition journal')
    if monitor_interval is not None and (type(monitor_interval) not in (int,float)
            or not isfinite(monitor_interval) or not .05<=monitor_interval<=1):
        raise ValueError('invalid monitor interval')
    with owned_job_lab() as job:
        session=_ControlledJob(job,asset,credentials,clock=clock,
                              wall_clock=wall_clock,max_ttl=max_ttl,journal=journal)
        try:
            session._start_monitor(monitor_interval)
            yield session
        finally:
            session._close()
