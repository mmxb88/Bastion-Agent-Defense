"""Opt-in managed loopback TCP admission, not an OS firewall.

Only connections opened through this connector are governed. Existing
connections are not interrupted. No DNS, arbitrary destination, remote
listener, process termination or host-wide network changes.
"""
from dataclasses import dataclass
from math import isfinite
import secrets
import socket
from threading import Lock
from time import monotonic,time
from .admin import Admin,Command,Credential
from .containment import Containment,Scope,Result


@dataclass(frozen=True)
class ConnectionResult:
    status: str
    connection: socket.socket | None = None


class ManagedTcp:
    """One immutable loopback destination; trusted local caller.

    Admission and authenticated operator commands serialize through one lock.
    A permitted connect can complete before a subsequent block; the gate does
    not recall a socket already returned. Session restart clears restrictions.
    """
    def __init__(self,asset,port,credentials,*,timeout=1,max_ttl=30,
                 clock=monotonic,wall_clock=time):
        if (type(port) is not int or not 1<=port<=65535
                or type(timeout) not in (int,float) or not isfinite(timeout)
                or not .05<=timeout<=3
                or type(max_ttl) is not int or not 1<=max_ttl<=60
                or not callable(clock) or not callable(wall_clock)
                or type(credentials) is not dict or not credentials
                or any(type(c) is not Credential or c.assets!=frozenset({asset})
                       for c in credentials.values())):
            raise ValueError('invalid managed TCP policy')
        self._scope=Scope(asset,f'tcp:127.0.0.1:{port}')
        self._audience='bastion-v85-tcp-'+secrets.token_hex(24)
        self._port,self._timeout=port,timeout
        self._backend=Containment(capacity=1,max_ttl=max_ttl,clock=clock)
        self._admin=Admin(self._backend,credentials,audience=self._audience,
                          capacity=256,max_validity=30,clock=wall_clock)
        self._closed,self._fault=False,False
        self._lock=Lock()

    @property
    def scope(self):
        return self._scope

    @property
    def audience(self):
        return self._audience

    def execute(self,command,tag):
        with self._lock:
            if self._closed or self._fault:
                return Result('unavailable')
            if type(command) is not Command or command.scope!=self._scope:
                return Result('unauthorized')
            try:
                result=self._admin.execute(command,tag)
                if result.status=='unavailable':
                    self._fault=True
                return result
            except Exception:
                self._fault=True
                return Result('unavailable')

    def poll(self):
        """Reconcile admission state without opening a socket."""
        with self._lock:
            if self._closed or self._fault:
                return Result('unavailable')
            try:
                decision=self._backend.check(self._scope)
                if decision.status in ('contained','clear'):
                    return decision
            except Exception:
                pass
            self._fault=True
            return Result('unavailable')

    def connect(self):
        with self._lock:
            if self._closed or self._fault:
                return ConnectionResult('unavailable')
            try:
                decision=self._backend.check(self._scope)
                if type(decision) is not Result:
                    raise RuntimeError('invalid decision')
            except Exception:
                self._fault=True
                return ConnectionResult('unavailable')
            if decision.status=='contained':
                return ConnectionResult('denied')
            if decision.status!='clear':
                self._fault=True
                return ConnectionResult('unavailable')
            sock=None
            try:
                sock=socket.socket(socket.AF_INET,socket.SOCK_STREAM)
                sock.settimeout(self._timeout)
                sock.connect(('127.0.0.1',self._port))
                return ConnectionResult('connected',sock)
            except Exception as exc:
                try:
                    if sock is not None:
                        sock.close()
                except Exception:
                    self._fault=True
                    return ConnectionResult('unavailable')
                if isinstance(exc,OSError):
                    return ConnectionResult('connect_failed')
                self._fault=True
                return ConnectionResult('unavailable')

    def close(self):
        with self._lock:
            self._closed=True
