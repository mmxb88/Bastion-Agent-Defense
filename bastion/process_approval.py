"""Short-lived operator approval for a pre-enrolled process instance.

This gate issues eligibility only. It does not suspend/kill processes,
change firewall rules or authorize an OS operation by itself. A future
enforcer must bind and revalidate the same kernel object before acting.
Trusted local owner, session-scoped approvals, no persistent OS effects.
"""
import os
import secrets
from threading import Lock
from time import monotonic, time
from .admin import Admin, Command, Credential
from .containment import Containment, Scope, Result
from .windows_process_identity import ProcessIdentity, inspect_identity


class ProcessApproval:
    def __init__(self, asset, identity, credentials, *, protected_pids=(),
                 max_ttl=30, clock=monotonic, wall_clock=time,
                 identity_source=inspect_identity):
        if (type(identity) is not ProcessIdentity or type(protected_pids) is not tuple
                or len(protected_pids)>256
                or any(type(p) is not int or not 0<=p<2**32 for p in protected_pids)
                or type(max_ttl) is not int or not 1<=max_ttl<=60
                or not all(callable(x) for x in (clock,wall_clock,identity_source))
                or type(credentials) is not dict or not credentials
                or any(type(c) is not Credential or c.assets!=frozenset({asset})
                       for c in credentials.values())):
            raise ValueError('invalid process approval policy')
        if identity.pid in {0,4,os.getpid(),os.getppid(),*protected_pids}:
            raise ValueError('protected process')
        self._scope=Scope(asset,f'process:{identity.pid}:{identity.created_100ns}')
        self._audience='bastion-v85-'+secrets.token_hex(24)
        self._identity,self._source=identity,identity_source
        self._fault=False
        self._decision_fault=False
        self._closed=False
        self._lock=Lock()
        self._backend=Containment(capacity=1,max_ttl=max_ttl,clock=clock)
        # Admin is the existing authenticated, nonce-reserving command path.
        # Scope is checked before forwarding and rechecked after authentication.
        owner=self
        class Backend:
            def approve(self,scope,ttl,*,approval_id):
                if scope!=owner.scope or not owner._matches():
                    return Result('identity_uncertain')
                result=owner._backend.approve(scope,ttl,approval_id=approval_id)
                if result.status=='contained':
                    return Result('eligible',result.revision,result.expires)
                return result
            def revoke(self,scope,*,revision):
                if scope!=owner.scope:
                    return Result('unauthorized')
                return owner._backend.revoke(scope,revision=revision)
        self._admin=Admin(Backend(),credentials,audience=self.audience,
                          capacity=256,max_validity=30,clock=wall_clock)

    @property
    def scope(self):
        return self._scope

    @property
    def audience(self):
        return self._audience

    def _matches(self):
        if self._fault or self._closed:
            return False
        try:
            actual=self._source(self._identity.pid)
            if type(actual) is ProcessIdentity and actual==self._identity:
                return True
        except Exception:
            pass
        self._fault=True
        return False

    def execute(self,command,tag):
        with self._lock:
            if self._closed or self._decision_fault:
                return Result('unavailable')
            if type(command) is not Command or command.scope!=self.scope:
                return Result('unauthorized')
            try:
                result=self._admin.execute(command,tag)
            except Exception:
                result=Result('unavailable')
            if result.status=='unavailable':
                self._decision_fault=True
            return result

    def check(self):
        with self._lock:
            if self._decision_fault:
                return Result('unavailable')
            if not self._matches():
                return Result('identity_uncertain')
            try:
                result=self._backend.check(self.scope)
            except Exception:
                result=Result('unavailable')
            if result.status=='unavailable':
                self._decision_fault=True
                return result
            if result.status=='contained':
                return Result('eligible',result.revision,result.expires)
            return result

    def close(self):
        with self._lock:
            self._closed=True
