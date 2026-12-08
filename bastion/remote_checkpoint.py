"""Opt-in remote-first checkpoint coordinator; no implicit reconciliation."""
from threading import Lock
from .audit import AuditError
from .checkpoint_store import _valid
from .witness import WitnessedCheckpoint
from .remote_witness_client import WitnessClient


class RemoteCheckpoint:
    """One cooperative writer; remote state must agree on every read.

    Provisioning and mandatory trusted configuration are external. A failed
    transition latches uncertainty, including remote commit without local commit.
    """
    def __init__(self, local, remote):
        if type(local) is not WitnessedCheckpoint or type(remote) is not WitnessClient:
            raise ValueError('invalid remote checkpoint components')
        if (local._primary._instance != remote._instance or
                local._primary._stream != remote._stream):
            raise ValueError('remote checkpoint scope mismatch')
        self._local, self._remote = local, remote
        self._lock, self._fault = Lock(), False
        self.read()

    def _agree(self):
        cp = self._local.read()
        if self._remote.read() != cp:
            raise AuditError('remote checkpoint disagreement')
        return cp

    def read(self):
        with self._lock:
            if self._fault:
                raise AuditError('remote checkpoint reconciliation required')
            try:
                return self._agree()
            except Exception as exc:
                self._fault = True
                raise AuditError('remote checkpoint unavailable or divergent') from exc

    def advance(self, old, new):
        if not _valid(old) or not _valid(new) or new[0] != old[0]+1:
            raise ValueError('invalid checkpoint transition')
        with self._lock:
            if self._fault:
                raise AuditError('remote checkpoint reconciliation required')
            try:
                if self._agree() != old:
                    return False
                if self._remote.advance(old, new) is not True:
                    raise AuditError('remote advance rejected')
                if self._local.advance(old, new) is not True or self._agree() != new:
                    raise AuditError('local checkpoint advance uncertain')
                return True
            except Exception as exc:
                self._fault = True
                raise AuditError('remote checkpoint advance uncertain') from exc
