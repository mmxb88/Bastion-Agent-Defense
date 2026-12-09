"""Trusted local HMAC journal for native owned-job transitions.

Dedicated audit stream and independently retained checkpoint required.
No raw commands, keys, or paths recorded. A missing result is not rollback.
"""
from threading import Lock
from .audit import Audit
from .containment import Scope


class JobTransitionJournal:
    def __init__(self,audit,read_checkpoint,advance_checkpoint):
        if (type(audit) is not Audit or not callable(read_checkpoint)
                or not callable(advance_checkpoint)):
            raise ValueError('invalid transition journal')
        self._audit,self._read,self._advance=audit,read_checkpoint,advance_checkpoint
        self._lock=Lock()
        self._fault=False
        # Require a dedicated fresh stream for each owned job session.
        cp=self._read()
        if cp[0]!=0 or self._audit.verify(cp)!=cp:
            raise ValueError('fresh dedicated transition stream required')

    def _record(self,scope,operation,outcome):
        cp=self._read()
        if self._audit.verify(cp)!=cp:
            raise RuntimeError('unanchored transition tail')
        new=self._audit.append(operation=operation,asset=scope.asset,
            actor=scope.actor,outcome=outcome,checkpoint=cp)
        if self._advance(cp,new) is not True or self._read()!=new:
            raise RuntimeError('transition checkpoint uncertain')

    def execute(self,scope,enabled,effect):
        if type(scope) is not Scope or type(enabled) is not bool or not callable(effect):
            raise ValueError('invalid transition')
        operation='job_restrict' if enabled else 'job_restore'
        with self._lock:
            if self._fault:
                raise RuntimeError('transition journal unavailable')
            try:
                self._record(scope,operation,'intent')
                try:
                    effect()
                except Exception:
                    self._record(scope,operation,'result:uncertain')
                    raise
                self._record(scope,operation,'result:verified')
            except Exception:
                self._fault=True
                raise
