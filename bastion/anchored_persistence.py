"""One-time witnessed pin for a persistence reference.

Only an explicit provisioning operation may advance the two anchors from
zero to one. Runtime comparison never initializes, repairs or advances them.
A restored authentic reference cannot be substituted while the anchors retain
the original pin. Coordinated rollback of all trusted state or compromise of
the keys remains outside this local trust model.
"""
from hashlib import sha256
from threading import Lock
import hmac
from .audit import AuditError,ZERO
from .persistence_baseline import PersistenceBaseline
from .checkpoint_store import CheckpointStore
from .witness import WitnessedCheckpoint


_STREAM='endpoint-persistence-reference-v1'


def open_anchors(primary,witness,primary_key,witness_key,*,installation,initialize=False):
    if (type(primary_key) is not bytes or len(primary_key)!=32
            or type(witness_key) is not bytes or len(witness_key)!=32
            or primary_key==witness_key or type(initialize) is not bool):
        raise ValueError('distinct anchor keys required')
    # Domain separation from the endpoint alert journal.
    p=CheckpointStore(primary,hmac.digest(primary_key,b'bastion-persistence-primary-v1','sha256'),
                      instance=installation,stream=_STREAM,initialize=initialize)
    w=CheckpointStore(witness,hmac.digest(witness_key,b'bastion-persistence-witness-v1','sha256'),
                      instance=installation,stream=_STREAM,initialize=initialize)
    return WitnessedCheckpoint(p,w)


def pin_once(baseline,anchors,snapshots):
    """Explicit new-installation provisioning only. Never called on reopen."""
    if type(baseline) is not PersistenceBaseline or type(anchors) is not WitnessedCheckpoint:
        raise ValueError('invalid reference provisioning policy')
    raw=baseline.create(snapshots)
    old=(0,ZERO)
    new=(1,sha256(raw).digest())
    if anchors.read()!=old:
        raise AuditError('reference already provisioned')
    if anchors.advance(old,new) is not True or anchors.read()!=new:
        raise AuditError('reference pin uncertain')
    return raw


class AnchoredPersistenceBaseline:
    def __init__(self,baseline,anchors,raw):
        if type(baseline) is not PersistenceBaseline or type(anchors) is not WitnessedCheckpoint:
            raise ValueError('invalid reference policy')
        baseline._read(raw)
        self._baseline,self._anchors,self._raw=baseline,anchors,raw
        self._pin=(1,sha256(raw).digest())
        self._lock=Lock()
        self._fault=False
        self._verify()

    def _verify(self):
        if self._anchors.read()!=self._pin:
            raise AuditError('reference pin mismatch')

    def compare(self,snapshots):
        return self._compare(snapshots,partial=False)

    def compare_partial(self,snapshots):
        return self._compare(snapshots,partial=True)

    def _compare(self,snapshots,*,partial):
        with self._lock:
            if self._fault:
                raise AuditError('reference recovery required')
            try:
                self._verify()
                compare=self._baseline.compare_partial if partial else self._baseline.compare
                result=compare(self._raw,snapshots)
                self._verify()
                return result
            except Exception as exc:
                self._fault=True
                raise AuditError('reference comparison uncertain') from exc
