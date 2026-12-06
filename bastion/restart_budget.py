"""Persistent restart reservation counter backed by a dedicated trusted anchor."""
import hashlib
import json
from .audit import AuditError, ZERO
from .checkpoint_store import CheckpointStore


class RestartBudget:
    """Reserve before launching a replacement; failed launches consume a slot."""
    def __init__(self,store,*,limit):
        if type(store) is not CheckpointStore or store._stream!='restart-budget':
            raise ValueError('dedicated restart-budget anchor required')
        if type(limit) is not int or not 0<=limit<=10:
            raise ValueError('invalid restart limit')
        self._store,self._limit=store,limit
        self.read()

    def _digest(self,n):
        if n==0:
            return ZERO
        payload=json.dumps(['bastion-restart-budget-v1',self._store._instance,self._limit,n],
                           ensure_ascii=True,separators=(',',':')).encode('ascii')
        return hashlib.sha256(payload).digest()

    def read(self):
        n,digest=self._store.read()
        if not 0<=n<=self._limit or digest!=self._digest(n):
            raise AuditError('restart budget policy mismatch')
        return n

    def reserve(self,expected):
        if type(expected) is not int or not 0<=expected<=self._limit:
            raise ValueError('invalid restart count')
        if self.read()!=expected or expected==self._limit:
            return False
        old=(expected,self._digest(expected))
        new=(expected+1,self._digest(expected+1))
        if self._store.advance(old,new) is not True:
            return False
        if self.read()!=expected+1:
            raise AuditError('restart reservation uncertain')
        return True
