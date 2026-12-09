"""Explicit persistent endpoint service entry; never provisions on startup.

A trusted installer must provision separate protected roots under the dedicated
identity. No automatic recovery, credential export, or remote witness fallback.
The service retains its cooperative writer lease until sensor shutdown and
final evidence verification. Keys/ACLs are rechecked at normal shutdown;
journal integrity is checked by each observation. No telemetry listener.
"""
import os
import sys
from math import isfinite
from time import monotonic
from dataclasses import replace
from .endpoint_service import EndpointService
from .telemetry import Collector
from .windows_endpoint_profile import build_review
from .windows_endpoint_state import open_state


class PersistentEndpointService:
    def __init__(self,opener,builder,report,*,startup_timeout=30,clock=monotonic):
        if (not all(callable(x) for x in (opener,builder,report))
                or type(startup_timeout) not in (int,float)
                or not isfinite(startup_timeout) or not .1<=startup_timeout<=60
                or not callable(clock)):
            raise ValueError('invalid persistent endpoint configuration')
        self._opener,self._builder,self._report=opener,builder,report
        self._timeout=startup_timeout
        self._clock=clock
        self._last_clock=None
        self._context,self._service=None,None
        self._state='new'

    @property
    def state(self):
        return self._state

    def _now(self):
        now=self._clock()
        if (type(now) not in (int,float) or not isfinite(now) or now<0
                or (self._last_clock is not None and now<self._last_clock)):
            raise RuntimeError('invalid persistent admission clock')
        self._last_clock=now
        return now

    def _remaining(self,deadline):
        remaining=deadline-self._now()
        if remaining<=0:
            raise RuntimeError('persistent admission deadline exhausted')
        return min(self._timeout,remaining)

    def _release(self,exc):
        context,self._context=self._context,None
        self._service=None
        if context is not None:
            context.__exit__(*exc)

    def admit(self):
        if self._state!='new':
            raise RuntimeError('persistent endpoint cannot restart')
        self._state='starting'
        try:
            deadline=self._now()+self._timeout
            context=self._opener()
            self._remaining(deadline)
            journal,keys=context.__enter__()
            self._context=context
            self._remaining(deadline)
            review=self._builder(journal,keys)
            remaining=self._remaining(deadline)
            self._service=EndpointService(review,self._report,startup_timeout=max(.1,remaining),clock=self._now)
            if self._service.admit(deadline=deadline) is not True:
                raise RuntimeError('endpoint admission refused')
            self._state='running'
            return True
        except BaseException:
            self._state='fault'
            self._release(sys.exc_info())
            raise

    def inspect(self):
        if self._state!='running':
            raise RuntimeError('persistent endpoint not running')
        try:
            if self._service.inspect() is not True:
                raise RuntimeError('endpoint inspection refused')
            return True
        except BaseException:
            self._state='fault'
            raise

    def shutdown(self):
        if self._context is None or self._service is None:
            raise RuntimeError('no admitted endpoint lease')
        try:
            if self._service.shutdown() is not True or self._state!='running':
                raise RuntimeError('endpoint shutdown uncertain')
        except BaseException:
            self._state='fault'
            self._release(sys.exc_info())
            raise
        try:
            self._release((None,None,None))
        except BaseException:
            self._state='fault'
            raise
        self._state='stopped'
        return True


def persistent_service(name,state,secret_root,sid,asset,report,*,
                       process_interval=1,startup_timeout=30,history=False,integrity_monitor=None,reference=False,protected_files=None):
    """Run the pre-provisioned local-witness profile under SCM.

    Selected-instance and aggregate host TCP observations remain separate.
    The collector credential is reserved for a trusted future ingestion adapter.
    No key or event input is exposed by this entry point.
    """
    if type(history) is not bool or type(reference) is not bool:
        raise ValueError('invalid history policy')
    journal_ref=[]
    def builder(journal,keys):
        journal_ref.append(journal)
        collectors={'endpoint-local':Collector(keys.telemetry,frozenset({asset}),
                                                frozenset({'decoy_access'}))}
        options={}
        if protected_files is not None:
            options['protected_files']=protected_files
        if reference:
            from .windows_endpoint_state import load_reference
            options['persistence_reference']=load_reference(state,keys,asset)
        return build_review(asset,collectors,audience=name,expected_sid=sid,
                            pid=os.getpid(),journal=journal,
                            process_interval=process_interval,integrity_monitor=integrity_monitor,**options)
    def deliver(result):
        if result.evidence=='unavailable':
            return report(result)
        try:
            entries=journal_ref[0].recent()
        except Exception:
            # Never retain an apparently valid history when verification fails.
            degraded=replace(result,visibility='degraded',evidence='unavailable')
            report(degraded)
            return False
        return report(result,history=entries)
    return PersistentEndpointService(
        lambda:open_state(state,secret_root,sid,name,asset,**({'reference':True} if reference else {})),builder,deliver if history else report,
        startup_timeout=startup_timeout)


def run_persistent_scm(name,state,secret_root,sid,asset,report,*,
                       review_interval=5,process_interval=1,startup_timeout=30):
    from .windows_scm import run_scm
    if (type(review_interval) not in (int,float) or not isfinite(review_interval)
            or not .5<=review_interval<=10):
        raise ValueError('invalid persistent service interval')
    service=persistent_service(name,state,secret_root,sid,asset,report,
                               process_interval=process_interval,startup_timeout=startup_timeout)
    return run_scm(name,service.admit,service.shutdown,idle=service.inspect,
                   interval=review_interval)
