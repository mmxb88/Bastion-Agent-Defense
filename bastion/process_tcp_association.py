"""Conservative TCP observation for one explicitly selected process instance.

Bracket the TCP snapshot with two limited-rights identity queries. This
narrows PID-reuse ambiguity, but cannot prove socket ownership or liveness:
the OS TCP row may be stale and the snapshots are not atomic. No enforcement,
payload capture or connection initiation.
"""
from dataclasses import dataclass
from math import isfinite
from time import monotonic
from .windows_process_identity import ProcessIdentity, inspect_identity
from .windows_tcp_sensor import TcpEndpoint, tcp_inventory, MAX_ENDPOINTS


@dataclass(frozen=True)
class Association:
    status: str
    identity: ProcessIdentity | None = None
    endpoints: tuple = ()
    observed_at: float | None = None


def observe_tcp(expected, *, family=4, capacity=MAX_ENDPOINTS, max_duration=2,
                identity_source=inspect_identity, tcp_source=tcp_inventory,
                clock=monotonic):
    """Read one bounded table; associate only on matching before/after identity.

    A successful result is labelled candidate, not verified ownership.
    An empty candidate reports no matching rows in this snapshot only.
    """
    if (type(expected) is not ProcessIdentity
            or type(family) is not int or family not in (4,6)
            or type(capacity) is not int or not 1 <= capacity <= MAX_ENDPOINTS
            or type(max_duration) not in (int,float) or not isfinite(max_duration)
            or not .01 <= max_duration <= 30
            or not all(callable(x) for x in (identity_source,tcp_source,clock))):
        raise ValueError('invalid association policy')
    def read_clock():
        stamp = clock()
        if type(stamp) not in (int,float) or not isfinite(stamp) or stamp < 0:
            raise ValueError('invalid clock')
        return stamp
    try:
        start = read_clock()
        before = identity_source(expected.pid)
        if type(before) is not ProcessIdentity or before != expected:
            return Association('identity_uncertain')
        rows = tcp_source(family=family,capacity=capacity)
        sampled = read_clock()
        if sampled < start or sampled-start > max_duration:
            return Association('timing_uncertain')
        if (type(rows) is not tuple or len(rows) > capacity
                or any(type(x) is not TcpEndpoint or type(x.family) is not int
                       or x.family != family or type(x.owner_pid) is not int
                       or not 0 <= x.owner_pid < 2**32 for x in rows)):
            return Association('inventory_uncertain')
        after = identity_source(expected.pid)
        if type(after) is not ProcessIdentity or after != expected:
            return Association('identity_uncertain')
        end = read_clock()
        if end < sampled or end-start > max_duration:
            return Association('timing_uncertain')
        # Retain only established and listening observations, not TIME_WAIT
        # or other transitional states with greater attribution ambiguity.
        selected = tuple(x for x in rows if x.owner_pid == expected.pid
                         and type(x.state) is int and x.state in (2,5))
        return Association('candidate', expected, selected, sampled)
    except Exception:
        return Association('source_unavailable')
