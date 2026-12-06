"""Strict agreement between separately provisioned checkpoint stores."""
import os
from threading import Lock
from .audit import AuditError
from .checkpoint_store import CheckpointStore, _valid


class WitnessedCheckpoint:
    """Single coordinator; no automatic repair of partially committed updates."""
    def __init__(self, primary, witness):
        if type(primary) is not CheckpointStore or type(witness) is not CheckpointStore:
            raise ValueError('invalid checkpoint stores')
        if primary is witness or os.path.samefile(primary._path, witness._path):
            raise ValueError('distinct stores required')
        if primary._key == witness._key or primary._instance != witness._instance or primary._stream != witness._stream:
            raise ValueError('distinct keys and matching stream required')
        self._primary, self._witness = primary, witness
        self._lock, self._fault = Lock(), False
        self.read()

    def _agree(self):
        cp = self._primary.read()
        if cp != self._witness.read():
            raise AuditError('checkpoint disagreement')
        return cp

    def read(self):
        with self._lock:
            if self._fault:
                raise AuditError('witness recovery required')
            try:
                return self._agree()
            except Exception as exc:
                self._fault = True
                raise AuditError('witness unavailable or divergent') from exc

    def advance(self, old, new):
        if not _valid(old) or not _valid(new) or new[0] != old[0]+1:
            raise ValueError('invalid transition')
        with self._lock:
            if self._fault:
                raise AuditError('witness recovery required')
            try:
                if self._agree() != old:
                    return False
                # Advance witness first. Any partial commit requires reconciliation.
                if self._witness.advance(old, new) is not True:
                    raise AuditError('witness advance rejected')
                if self._primary.advance(old, new) is not True:
                    raise AuditError('primary advance rejected')
                if self._agree() != new:
                    raise AuditError('unexpected checkpoint after advance')
                return True
            except Exception as exc:
                self._fault = True
                raise AuditError('witnessed advance uncertain') from exc
