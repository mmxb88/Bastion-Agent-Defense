"""Read-only host TCP table review, not traffic capture or process attribution.

Two non-atomic snapshots; PID groups are OS-reported candidates only. No
addresses, ports or PIDs leave the sampler. No baseline of normality,
malware classification, firewall actions or authorization decision.
"""
from dataclasses import dataclass
from ipaddress import ip_address
from math import isfinite
from time import perf_counter
from .windows_tcp_sensor import TcpEndpoint,MAX_ENDPOINTS,tcp_inventory


@dataclass(frozen=True)
class HostTcpReview:
    status:str
    ipv4_established:int=0
    ipv6_established:int=0
    listeners:int=0
    peer_groups_review:int=0


def sample(*,source=tcp_inventory,clock=perf_counter,capacity=MAX_ENDPOINTS,
           peer_threshold=40,max_duration=2):
    if (not callable(source) or not callable(clock)
            or type(capacity) is not int or not 1<=capacity<=MAX_ENDPOINTS
            or type(peer_threshold) is not int or not 2<=peer_threshold<=2*capacity
            or type(max_duration) not in (float,int) or not isfinite(max_duration)
            or not .01<=max_duration<=30):
        raise ValueError('invalid host TCP policy')
    try:
        def stamp():
            value=clock()
            if type(value) not in (float,int) or not isfinite(value) or value<0:
                raise ValueError('invalid sample clock')
            return value
        start=stamp()
        previous=start
        counts=[]
        listeners=0
        peers={}
        for family in (4,6):
            rows=source(family=family,capacity=capacity)
            end=stamp()
            if end<previous or end-start>max_duration:
                return HostTcpReview('timing_uncertain')
            start_family=end
            if type(rows) is not tuple or len(rows)>capacity:
                raise ValueError('invalid inventory')
            established=0
            seen=set()
            for row in rows:
                if (type(row) is not TcpEndpoint or type(row.family) is not int
                        or row.family!=family or type(row.owner_pid) is not int
                        or not 0<=row.owner_pid<2**32 or type(row.state) is not int
                        or not 1<=row.state<=12):
                    raise ValueError('invalid inventory row')
                if row.state not in (2,5):
                    continue
                if row in seen:
                    raise ValueError('duplicate active endpoint')
                seen.add(row)
                def address(value,scope):
                    if (type(value) is not str or len(value)>45 or '%' in value
                            or type(scope) is not int or not 0<=scope<2**32
                            or (family==4 and scope!=0)):
                        raise ValueError('invalid address')
                    ip=ip_address(value)
                    if ip.version!=family or str(ip)!=value:
                        raise ValueError('invalid address')
                    return ip
                address(row.local_address,row.local_scope)
                if type(row.local_port) is not int or not 1<=row.local_port<=65535:
                    raise ValueError('invalid local port')
                if row.state==2:
                    if row.remote_address is not None or row.remote_port is not None or type(row.remote_scope) is not int or row.remote_scope!=0:
                        raise ValueError('invalid listener')
                    listeners+=1
                    continue
                remote=address(row.remote_address,row.remote_scope)
                if type(row.remote_port) is not int or not 1<=row.remote_port<=65535:
                    raise ValueError('invalid remote port')
                established+=1
                if row.owner_pid and not remote.is_loopback and not remote.is_unspecified:
                    # Treat IPv4-mapped IPv6 addresses as IPv4 for peer diversity.
                    mapped=getattr(remote,'ipv4_mapped',None)
                    if mapped is not None:
                        remote=mapped
                    if not remote.is_loopback and not remote.is_unspecified:
                        peers.setdefault(row.owner_pid,set()).add((str(remote),row.remote_scope if remote.version==6 else 0))
            counts.append(established)
            final=stamp()
            if final<start_family or final-start>max_duration:
                return HostTcpReview('timing_uncertain')
            # The next family must not move the observation clock backwards.
            previous=final
        groups=sum(len(values)>=peer_threshold for values in peers.values())
        return HostTcpReview('review' if groups else 'observed',*counts,listeners,groups)
    except Exception:
        return HostTcpReview('inventory_unavailable')
