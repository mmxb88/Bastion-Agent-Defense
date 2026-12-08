"""Bounded TCP behavior review for one selected process instance and family.

Signals describe observed endpoint changes, not traffic volume, outbound
direction, malicious intent, or proven socket ownership. No network action.
"""
from dataclasses import dataclass
from ipaddress import ip_address
from math import isfinite
from threading import Lock
from time import monotonic
from .process_tcp_association import Association
from .windows_process_identity import ProcessIdentity
from .windows_tcp_sensor import TcpEndpoint, MAX_ENDPOINTS


@dataclass(frozen=True)
class TcpReview:
    status: str
    signals: tuple = ()
    established: int = 0
    listeners: int = 0
    distinct_peers: int = 0
    new_peers: int = 0
    new_listeners: int = 0


class TcpBehavior:
    def __init__(self, identity, *, family=4, capacity=MAX_ENDPOINTS,
                 peer_threshold=20, max_gap=10, clock=monotonic):
        if (type(identity) is not ProcessIdentity or type(family) is not int
                or family not in (4,6) or type(capacity) is not int
                or not 1 <= capacity <= MAX_ENDPOINTS
                or type(peer_threshold) is not int or not 1 <= peer_threshold <= capacity
                or type(max_gap) not in (int,float) or not isfinite(max_gap)
                or not .01 <= max_gap <= 300 or not callable(clock)):
            raise ValueError('invalid TCP review policy')
        self._identity,self._family,self._capacity = identity,family,capacity
        self._threshold,self._gap,self._clock = peer_threshold,max_gap,clock
        self._last,self._now,self._fault = None,None,None
        self._peers,self._listeners = set(),set()
        self._lock = Lock()

    def _fail(self,reason):
        self._fault=reason
        return TcpReview(reason)

    def _address(self,value,scope):
        if (type(value) is not str or not 1 <= len(value) <= 45
                or '%' in value or type(scope) is not int or not 0 <= scope < 2**32
                or (self._family==4 and scope!=0)):
            raise ValueError('invalid address')
        addr=ip_address(value)
        if addr.version!=self._family or str(addr)!=value:
            raise ValueError('invalid address')
        return (value,scope)

    def consume(self, observation):
        with self._lock:
            if self._fault:
                return TcpReview(self._fault)
            if (type(observation) is not Association or observation.status!='candidate'
                    or type(observation.identity) is not ProcessIdentity
                    or observation.identity!=self._identity):
                return self._fail('visibility_uncertain')
            stamp=observation.observed_at
            try:
                now=self._clock()
                if (type(now) not in (int,float) or not isfinite(now) or now<0
                        or (self._now is not None and now<self._now)):
                    raise ValueError('invalid clock')
            except Exception:
                return self._fail('clock_invalid')
            if (type(stamp) not in (int,float) or not isfinite(stamp)
                    or not 0 <= stamp <= now or now-stamp>self._gap
                    or (self._last is not None and not 0<stamp-self._last<=self._gap)):
                return self._fail('timing_uncertain')
            rows=observation.endpoints
            if type(rows) is not tuple or len(rows)>self._capacity:
                return self._fail('inventory_uncertain')
            peers,listeners,seen=set(),set(),set()
            established=0
            try:
                for row in rows:
                    if (type(row) is not TcpEndpoint or type(row.family) is not int
                            or row.family!=self._family or type(row.owner_pid) is not int
                            or row.owner_pid!=self._identity.pid
                            or type(row.state) is not int or row.state not in (2,5)
                            or type(row.local_port) is not int or not 1<=row.local_port<=65535):
                        raise ValueError('invalid endpoint')
                    local=self._address(row.local_address,row.local_scope)
                    if row.state==2:
                        if (row.remote_address is not None or row.remote_port is not None
                                or type(row.remote_scope) is not int or row.remote_scope!=0):
                            raise ValueError('invalid listener')
                        listeners.add((local,row.local_port))
                    else:
                        if type(row.remote_port) is not int or not 1<=row.remote_port<=65535:
                            raise ValueError('invalid remote port')
                        remote=self._address(row.remote_address,row.remote_scope)
                        peers.add(remote)
                        established+=1
                    if row in seen:
                        raise ValueError('duplicate endpoint')
                    seen.add(row)
            except (ValueError,TypeError):
                return self._fail('inventory_uncertain')
            baseline=self._last is None
            new_peers=0 if baseline else len(peers-self._peers)
            new_listeners=0 if baseline else len(listeners-self._listeners)
            self._peers,self._listeners,self._last,self._now=peers,listeners,stamp,now
            signals=[]
            if len(peers)>=self._threshold:
                signals.append('peer_diversity')
            if new_listeners:
                signals.append('new_listener_observed')
            return TcpReview('review' if signals else 'baseline' if baseline else 'routine',
                             tuple(signals),established,len(listeners),len(peers),
                             new_peers,new_listeners)
