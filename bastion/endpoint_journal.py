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
from .alert_categories import categories,valid_mask

_VIS=('healthy','limited','degraded','starting')
_PRI=('routine','undetermined','review','urgent_review')
_TRI=_PRI+('observe',)


@dataclass(frozen=True)
class RetainedAlert:
    visibility: str
    priority: str
    triage: str
    sequence: int
    categories: int=0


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
        return cp,self._summary(cp[0],raw)

    def _summary(self,sequence,raw):
        payload=json.loads(raw)
        if type(payload) is not list or len(payload)!=4 or any(type(v) is not str for v in payload):
            raise AuditError('invalid endpoint payload')
        op,asset,actor,outcome=payload
        fields=outcome.split(':')
        if len(fields) not in (3,4):
            raise AuditError('invalid endpoint outcome')
        visibility,priority,triage=fields[:3]
        mask=0
        if len(fields)==4:
            mask=int(fields[3],16)
            if not valid_mask(mask) or format(mask,'x')!=fields[3]:
                raise AuditError('invalid category encoding')
        if (op!='endpoint_review' or asset!=self._asset or actor!='asset-summary'
                or visibility not in _VIS or priority not in _PRI or triage not in _TRI
                or (priority not in ('review','urgent_review') and visibility!='degraded')):
            raise AuditError('unexpected endpoint evidence')
        return RetainedAlert(visibility,priority,triage,sequence,mask)

    def latest(self):
        with self._lock:
            if self._fault:
                raise AuditError('endpoint journal recovery required')
            try:
                return self._latest()[1]
            except Exception as exc:
                self._fault=True
                raise AuditError('endpoint evidence unavailable') from exc

    def recent(self,*,limit=20):
        """Verified retained summaries, without identities, raw events or keys."""
        if type(limit) is not int or not 1<=limit<=20:
            raise ValueError('invalid history limit')
        with self._lock:
            if self._fault:
                raise AuditError('endpoint journal recovery required')
            try:
                cp=self._read()
                rows=self._audit.recent_payloads(cp,limit=limit)
                expected=tuple(range(max(1,cp[0]-limit+1),cp[0]+1))
                if tuple(seq for seq,_ in rows)!=expected or self._read()!=cp:
                    raise AuditError('history checkpoint mismatch')
                return tuple(self._summary(seq,raw) for seq,raw in rows)
            except Exception as exc:
                self._fault=True
                raise AuditError('endpoint history unavailable') from exc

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
                mask=categories(report)
                outcome=':'.join((report.visibility,report.priority,report.triage,format(mask,'x')))
                new=self._audit.append(operation='endpoint_review',asset=self._asset,
                    actor='asset-summary',outcome=outcome,checkpoint=cp)
                if new[0]!=cp[0]+1 or self._advance(cp,new) is not True or self._read()!=new:
                    raise AuditError('checkpoint advance failed')
                return RetainedAlert(report.visibility,report.priority,report.triage,new[0],mask)
            except Exception as exc:
                self._fault=True
                raise AuditError('endpoint evidence retention uncertain') from exc
