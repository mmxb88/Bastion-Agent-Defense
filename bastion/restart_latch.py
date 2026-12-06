"""Persistent first-fault latch; no reset operation."""
import hashlib
import json
from .audit import AuditError, ZERO
from .checkpoint_store import CheckpointStore

REASONS=frozenset({
    'restart_budget_changed','clock_invalid','invalid_probe',
    'live_child_unhealthy','restart_budget_exhausted','preflight_rejected',
    'restart_reservation_rejected','invalid_replacement','replacement_exited',
    'replacement_unhealthy','supervision_failed'
})


class RestartLatch:
    def __init__(self,store):
        if type(store) is not CheckpointStore or store._stream!='restart-latch':
            raise ValueError('dedicated restart-latch anchor required')
        self._store=store
        self.read()

    def _digest(self,reason):
        return hashlib.sha256(json.dumps(
            ['bastion-restart-latch-v1',self._store._instance,reason],
            ensure_ascii=True,separators=(',',':')).encode('ascii')).digest()

    def read(self):
        n,digest=self._store.read()
        if (n,digest)==(0,ZERO):
            return None
        if n==1:
            for reason in REASONS:
                if digest==self._digest(reason):
                    return reason
        raise AuditError('invalid persistent restart latch')

    def trip(self,reason):
        if type(reason) is not str or reason not in REASONS:
            raise ValueError('invalid restart fault')
        existing=self.read()
        if existing is not None:
            return existing
        self._store.advance((0,ZERO),(1,self._digest(reason)))
        result=self.read()
        if result is None:
            raise AuditError('restart latch publication uncertain')
        return result
