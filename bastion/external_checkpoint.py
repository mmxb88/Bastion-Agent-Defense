"""Third authenticated administrative checkpoint in separately retained storage."""
import os
from pathlib import Path
from threading import Lock
from .audit import AuditError
from .checkpoint_store import CheckpointStore, _valid
from .witness import WitnessedCheckpoint

EXTERNAL_KEY='admin-external'


def external_path(root,path,*,initialize=False):
    from .local_service import _check
    path=Path(path).absolute()
    _check(path.parent,True)
    resolved=path.resolve()
    if resolved!=path or resolved.is_relative_to(root.resolve()) or root.resolve().is_relative_to(resolved):
        raise ValueError('external checkpoint must be outside local state, without symbolic aliases')
    if initialize:
        if os.path.lexists(path): raise ValueError('external checkpoint already exists')
    else:
        _check(path)
    return path


class ExternalCheckpoint:
    """Single cooperative writer; external-first, fail closed on partial commit."""
    def __init__(self,local,external):
        if type(local) is not WitnessedCheckpoint or type(external) is not CheckpointStore:
            raise ValueError('invalid checkpoint components')
        if (external._key in (local._primary._key,local._witness._key)
                or external._instance!=local._primary._instance or external._stream!=local._primary._stream
                or any(os.path.samefile(external._path,x._path) for x in (local._primary,local._witness))):
            raise ValueError('external checkpoint must be distinct')
        self._local,self._external=local,external
        self._lock,self._fault=Lock(),False
        self.read()

    def _agree(self):
        cp=self._local.read()
        if self._external.read()!=cp:
            raise AuditError('external checkpoint disagreement')
        return cp

    def read(self):
        with self._lock:
            if self._fault: raise AuditError('external checkpoint recovery required')
            try: return self._agree()
            except Exception as exc:
                self._fault=True
                raise AuditError('external checkpoint unavailable or divergent') from exc

    def advance(self,old,new):
        if not _valid(old) or not _valid(new) or new[0]!=old[0]+1:
            raise ValueError('invalid checkpoint transition')
        with self._lock:
            if self._fault: raise AuditError('external checkpoint recovery required')
            try:
                if self._agree()!=old: return False
                if self._external.advance(old,new) is not True:
                    raise AuditError('external checkpoint advance rejected')
                if self._local.advance(old,new) is not True or self._agree()!=new:
                    raise AuditError('local checkpoint advance uncertain')
                return True
            except Exception as exc:
                self._fault=True
                raise AuditError('external checkpoint advance uncertain') from exc
