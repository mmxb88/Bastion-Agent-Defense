"""Dedicated endpoint evidence stream using existing Audit and checkpoint contract.

Trusted single writer; archive summaries only, not raw observations or live
authorizations. A committed but unanchored tail requires manual recovery.
"""
from dataclasses import dataclass
import json
from threading import Lock
from .audit import Audit,AuditError
from .containment import _identifier
from .endpoint_review import EndpointReport

_VIS=('healthy','limited','degraded','starting')
_PRI=('routine','undetermined','review','urgent_review')
_TRI=_PRI+('observe',)


@dataclass(frozen=True)
class RetainedAlert:
    visibility: str
    priority: str
    triage: str
    sequence: int


class EndpointJournal:
    def __init__(self,audit,read_checkpoint,advance_checkpoint,*,asset):
        if (type(audit) is not Audit or not callable(read_checkpoint)
                or not callable(advance_checkpoint) or not _identifier(asset)):
            raise ValueError('invalid endpoint journal policy')
        self._audit,self._read,self._advance=audit,read_checkpoint,advance_checkpoint
        self._asset=asset
        self._fault=False
        self._lock=Lock()
        self.latest()

    @classmethod
    def witnessed(cls,audit,primary,witness,*,asset):
        """Require strict agreement of distinct, separately keyed local anchors."""
        from .witness import WitnessedCheckpoint
        coordinator=WitnessedCheckpoint(primary,witness)
        return cls(audit,coordinator.read,coordinator.advance,asset=asset)

    @classmethod
    def https_witnessed(cls,audit,primary,witness,*,asset,host,port=443,
                        cafile=None,timeout=5,client_key,witness_key):
        """Explicit remote-required profile; no local fallback on uncertainty."""
        from .witness import WitnessedCheckpoint
        from .remote_checkpoint import RemoteCheckpoint
        from .remote_witness_client import WitnessClient
        from .remote_witness_https import HTTPSExchange
        local=WitnessedCheckpoint(primary,witness)
        if type(audit) is not Audit or audit._stream!=primary._stream:
            raise ValueError('endpoint audit stream mismatch')
        remote=WitnessClient(instance=primary._instance,stream=primary._stream,
            client_key=client_key,witness_key=witness_key,
            exchange=HTTPSExchange(host,port=port,cafile=cafile,timeout=timeout))
        coordinator=RemoteCheckpoint(local,remote)
        return cls(audit,coordinator.read,coordinator.advance,asset=asset)

    @property
    def asset(self):
        return self._asset

    def _latest(self):
        cp=self._read()
        raw=self._audit.last_payload(cp)
        if self._read()!=cp:
            raise AuditError('checkpoint changed')
        if raw is None:
            return cp,None
        op,asset,actor,outcome=json.loads(raw)
        visibility,priority,triage=outcome.split(':')
        if (op!='endpoint_review' or asset!=self._asset or actor!='asset-summary'
                or visibility not in _VIS or priority not in _PRI or triage not in _TRI):
            raise AuditError('unexpected endpoint evidence')
        return cp,RetainedAlert(visibility,priority,triage,cp[0])

    def latest(self):
        with self._lock:
            if self._fault:
                raise AuditError('endpoint journal recovery required')
            try:
                return self._latest()[1]
            except Exception as exc:
                self._fault=True
                raise AuditError('endpoint evidence unavailable') from exc

    def record(self,report):
        if (type(report) is not EndpointReport or report.visibility not in _VIS
                or report.priority not in _PRI or report.triage not in _TRI):
            raise ValueError('invalid endpoint report')
        if report.priority not in ('review','urgent_review') and report.visibility!='degraded':
            raise ValueError('not an alert or visibility fault')
        with self._lock:
            if self._fault:
                raise AuditError('endpoint journal recovery required')
            try:
                cp,_=self._latest()
                outcome=':'.join((report.visibility,report.priority,report.triage))
                new=self._audit.append(operation='endpoint_review',asset=self._asset,
                    actor='asset-summary',outcome=outcome,checkpoint=cp)
                if new[0]!=cp[0]+1 or self._advance(cp,new) is not True or self._read()!=new:
                    raise AuditError('checkpoint advance failed')
                return RetainedAlert(report.visibility,report.priority,report.triage,new[0])
            except Exception as exc:
                self._fault=True
                raise AuditError('endpoint evidence retention uncertain') from exc
