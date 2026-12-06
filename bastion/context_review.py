"""Authenticated, event-bound context annotations. Never changes enforcement or tier."""
from dataclasses import dataclass, field
import hmac
import json
import math
from threading import Lock
from time import time
from .correlation import Event, KINDS, Correlator


@dataclass(frozen=True)
class ContextIssuer:
    key: bytes = field(repr=False)
    assets: frozenset
    roles: frozenset

    def __post_init__(self):
        if (type(self.key) is not bytes or len(self.key)<32
                or type(self.assets) is not frozenset or not 1<=len(self.assets)<=128
                or not all(Correlator._valid(a) for a in self.assets)
                or type(self.roles) is not frozenset or not self.roles
                or not self.roles<={'maintenance','concern'}):
            raise ValueError('invalid context issuer')


@dataclass(frozen=True)
class ContextClaim:
    issuer: str
    audience: str
    event_id: str
    event: Event
    claim_id: str
    issued: int
    expires: int
    role: str

    def payload(self):
        e=self.event
        if (not all(Correlator._valid(v) for v in (self.issuer,self.audience,self.event_id,self.claim_id))
                or type(e) is not Event or not all(Correlator._valid(v) for v in (e.actor,e.asset))
                or type(e.kind) is not str or e.kind not in KINDS
                or type(self.role) is not str or self.role not in ('maintenance','concern')
                or type(self.issued) is not int or type(self.expires) is not int
                or not 0<=self.issued<self.expires<2**53):
            raise ValueError('invalid context claim')
        return json.dumps(['bastion-context-v1',self.issuer,self.audience,self.event_id,
                           e.asset,e.actor,e.kind,self.claim_id,self.issued,self.expires,self.role],
                          ensure_ascii=True,separators=(',',':')).encode('ascii')


def sign_context(claim,key):
    if type(claim) is not ContextClaim or type(key) is not bytes or len(key)<32:
        raise ValueError('invalid context signing input')
    return hmac.digest(key,claim.payload(),'sha256')


@dataclass(frozen=True)
class ContextReview:
    status: str
    tier: str
    annotation: str | None = None


class ContextVerifier:
    """Trusted caller supplies an admitted event and its unique stable ID.

    Separate credentials are necessary, not proof of independent provenance.
    Replay state is process-local. Annotations never lower or raise the base tier.
    """
    def __init__(self,issuers,*,audience,telemetry_keys,window=60,capacity=256,clock=time):
        if (type(issuers) is not dict or not 1<=len(issuers)<=128
                or not all(Correlator._valid(k) and type(v) is ContextIssuer for k,v in issuers.items())
                or not Correlator._valid(audience)
                or type(telemetry_keys) is not tuple or not telemetry_keys
                or not all(type(k) is bytes and len(k)>=32 for k in telemetry_keys)
                or type(window) is not int or not 1<=window<=300
                or type(capacity) is not int or not 1<=capacity<=4096 or not callable(clock)):
            raise ValueError('invalid context configuration')
        keys=[v.key for v in issuers.values()]
        if len(set(keys))!=len(keys) or set(keys)&set(telemetry_keys):
            raise ValueError('context credentials must be distinct')
        self._issuers=dict(issuers)
        self._audience,self._window,self._capacity,self._clock=audience,window,capacity,clock
        self._seen={}
        self._high=float('-inf')
        self._lock=Lock()

    def annotate(self,event_id,event,tier,claim,tag):
        if type(tier) is not str or tier not in ('routine','review','urgent_review','visibility_degraded'):
            raise ValueError('invalid base tier')
        def result(status,annotation=None):
            return ContextReview(status,tier,annotation)
        if type(claim) is not ContextClaim or type(tag) is not bytes or len(tag)!=32:
            return result('invalid')
        try:
            payload=claim.payload()
        except ValueError:
            return result('invalid')
        issuer=self._issuers.get(claim.issuer)
        if (issuer is None or not hmac.compare_digest(tag,hmac.digest(issuer.key,payload,'sha256'))
                or type(event) is not Event or not Correlator._valid(event_id)
                or claim.audience!=self._audience or claim.event_id!=event_id or claim.event!=event
                or event.asset not in issuer.assets or claim.role not in issuer.roles):
            return result('unauthorized')
        if claim.expires-claim.issued>self._window:
            return result('invalid')
        with self._lock:
            try:
                now=self._clock()
            except Exception:
                return result('clock_invalid')
            if type(now) not in (int,float) or not math.isfinite(now) or now<self._high:
                return result('clock_invalid')
            self._high=now
            if not claim.issued<=now<claim.expires:
                return result('stale_or_future')
            self._seen={k:v for k,v in self._seen.items() if v>now}
            nonce=(claim.issuer,claim.claim_id)
            if nonce in self._seen:
                return result('duplicate')
            if len(self._seen)>=self._capacity:
                return result('context_capacity')
            self._seen[nonce]=claim.expires
            return result('annotated','maintenance_claim' if claim.role=='maintenance' else 'corroboration_claim')
