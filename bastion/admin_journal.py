"""Authenticated administrative intent/outcome audit; trusted local callers."""
import hashlib
import json
from threading import Lock
from .containment import Result


class AdminJournal:
    def __init__(self, audit, read_checkpoint, advance_checkpoint):
        self._audit = audit
        self._read = read_checkpoint
        self._advance = advance_checkpoint
        self._fault = False
        self._lock = Lock()
        # An unanchored tail requires explicit recovery, never silent adoption.
        cp = self._read()
        try:
            last = self._audit.last_payload(cp)
            if last is not None and not json.loads(last)[3].startswith('result:'):
                raise ValueError('unfinished administrative intent')
        except Exception as exc:
            raise ValueError('audit recovery required') from exc

    def _record(self, command, outcome):
        cp = self._read()
        if self._audit.verify(cp) != cp:
            raise ValueError('unanchored audit tail')
        new = self._audit.append(operation=command.operation, asset=command.scope.asset,
                                 actor=command.scope.actor, outcome=outcome, checkpoint=cp)
        if self._advance(cp, new) is not True or self._read() != new:
            raise ValueError('checkpoint advance failed')

    def execute(self, command, effect):
        """Only Admin may call this after authentication and nonce reservation."""
        with self._lock:
            if self._fault:
                return Result('audit_unavailable')
            fingerprint = hashlib.sha256(command.payload()).hexdigest()
            try:
                self._record(command, 'intent:' + fingerprint)
            except Exception:
                self._fault = True
                return Result('audit_unavailable')
            try:
                result = effect()
                if type(result) is not Result or result.status not in (
                    'contained', 'revoked', 'not_current', 'already_active',
                    'protected', 'capacity', 'invalid', 'unavailable'):
                    result = Result('unavailable')
            except Exception:
                result = Result('unavailable')
            try:
                self._record(command, 'result:' + fingerprint + ':' + result.status)
            except Exception:
                self._fault = True
                # The effect might already have committed. Never imply rollback.
                return Result('audit_uncertain')
            return result
