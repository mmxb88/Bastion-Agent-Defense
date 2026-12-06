"""Durable confirmed-denial evidence with an external checkpoint contract."""
from threading import Lock
from .audit import Audit, AuditError
from .containment import Scope


class IncidentJournal:
    """Dedicated single-writer audit stream; trusted local callers only."""
    def __init__(self, audit, read_checkpoint, advance_checkpoint):
        if type(audit) is not Audit or not callable(read_checkpoint) or not callable(advance_checkpoint):
            raise ValueError('invalid journal configuration')
        self._audit, self._read, self._advance = audit, read_checkpoint, advance_checkpoint
        self._lock = Lock()
        self._fault = False
        self.verify()

    def _exact(self):
        cp = self._read()
        if self._audit.verify(cp) != cp:
            raise AuditError('unanchored incident tail')
        return cp

    def verify(self):
        with self._lock:
            if self._fault:
                raise AuditError('incident journal recovery required')
            try:
                return self._exact()
            except Exception as exc:
                self._fault = True
                raise AuditError('incident journal unavailable') from exc

    def record(self, scope, *, issued):
        if type(scope) is not Scope or type(issued) is not int or not 0 <= issued < 2**53:
            raise ValueError('invalid incident')
        with self._lock:
            if self._fault:
                raise AuditError('incident journal recovery required')
            try:
                cp = self._exact()
                new = self._audit.append(operation='containment_denial', asset=scope.asset,
                                         actor=scope.actor, outcome='issued:' + str(issued), checkpoint=cp)
                if self._advance(cp, new) is not True or self._read() != new:
                    raise AuditError('checkpoint advance failed')
                return new
            except Exception as exc:
                self._fault = True
                raise AuditError('incident retention uncertain') from exc
