"""Bounded contextual annotations attached only to admitted telemetry."""
from dataclasses import dataclass, field
import math
import secrets
from threading import Lock
from time import monotonic
from .context_review import ContextVerifier, ContextClaim
from .context_journal import ContextJournal, DuplicateContextClaim
from .correlation import Event
from .telemetry import Telemetry, Admission


@dataclass(frozen=True)
class ContextAdmission:
    base: Admission
    context_status: str
    reference: str | None = None


@dataclass(frozen=True)
class Annotation:
    status: str
    tier: str | None = None
    claims: tuple = ()
    conflict: bool = False


@dataclass
class _Entry:
    event: Event
    tier: str
    expires: float
    claims: set = field(default_factory=set)


class ContextTelemetry:
    """One process, optional anchored evidence; no enforcement access.

    References are fresh random identifiers, not collector-supplied IDs.
    Context capacity is separate from base telemetry admission.
    """
    def __init__(self,telemetry,verifier,*,capacity=256,retention=120,clock=monotonic,journal=None):
        if (type(telemetry) is not Telemetry or type(verifier) is not ContextVerifier
                or telemetry._audience!=verifier._audience
                or {c.key for c in telemetry._keys.values()} & {i.key for i in verifier._issuers.values()}
                or type(capacity) is not int or not 1<=capacity<=4096
                or type(retention) is not int or not 1<=retention<=300 or not callable(clock)):
            raise ValueError('invalid contextual telemetry configuration')
        if journal is not None:
            if (type(journal) is not ContextJournal or journal._anchor._instance!=telemetry._audience
                    or ({journal._key,journal._anchor._key,journal._encryption_key} | set(journal._rotation_keys or ()) | ({journal._witness._key} if journal._witness is not None else set())) &
                       ({c.key for c in telemetry._keys.values()} | {i.key for i in verifier._issuers.values()})):
                raise ValueError('invalid context journal separation')
            journal.verify()
        self._journal=journal
        self._telemetry,self._verifier=telemetry,verifier
        self._capacity,self._retention,self._clock=capacity,retention,clock
        self._entries={}
        self._lost=False
        self._high=float('-inf')
        self._lock=Lock()

    def _now(self):
        now=self._clock()
        if type(now) not in (int,float) or not math.isfinite(now) or now<self._high:
            raise ValueError('invalid retention clock')
        self._high=now
        self._entries={k:v for k,v in self._entries.items() if v.expires>now}
        return now

    def references(self):
        """Trusted local consumer only; bounded snapshot of live references."""
        with self._lock:
            self._now()
            return tuple((ref,e.event,e.tier) for ref,e in self._entries.items())

    def healthy(self):
        with self._lock:
            try:
                self._now()
                if self._journal is not None:
                    self._journal.verify()
                return not self._lost
            except Exception:
                self._lost=True
                return False

    def ingest(self,envelope,tag):
        base=self._telemetry.ingest(envelope,tag)
        if base.status!='observed':
            return ContextAdmission(base,'not_admitted')
        with self._lock:
            try:
                now=self._now()
                if len(self._entries)>=self._capacity:
                    self._lost=True
                    return ContextAdmission(base,'context_capacity')
                ref=secrets.token_hex(32)
                if ref in self._entries:
                    self._lost=True
                    return ContextAdmission(base,'context_unavailable')
                self._entries[ref]=_Entry(envelope.event,base.tier,now+self._retention)
                return ContextAdmission(base,'registered',ref)
            except Exception:
                self._lost=True
                return ContextAdmission(base,'context_unavailable')

    def annotate(self,claim,tag):
        if type(claim) is not ContextClaim or type(claim.event_id) is not str or len(claim.event_id)!=64:
            return Annotation('invalid')
        with self._lock:
            try:
                self._now()
            except Exception:
                self._lost=True
                return Annotation('context_unavailable')
            entry=self._entries.get(claim.event_id)
            if entry is None:
                return Annotation('unknown_reference')
            result=self._verifier.annotate(claim.event_id,entry.event,entry.tier,claim,tag)
            if result.status!='annotated':
                return Annotation(result.status)
            if self._journal is not None:
                try:
                    self._journal.record(claim,tag,entry.tier)
                except DuplicateContextClaim:
                    claims=tuple(sorted(entry.claims))
                    return Annotation('duplicate',entry.tier,claims,
                                      len({role for _,role in claims})>1)
                except Exception:
                    self._lost=True
                    claims=tuple(sorted(entry.claims))
                    return Annotation('context_retention_uncertain',entry.tier,claims,
                                      len({role for _,role in claims})>1)
            entry.claims.add((claim.issuer,claim.role))
            claims=tuple(sorted(entry.claims))
            return Annotation('annotated',entry.tier,claims,len({role for _,role in claims})>1)
