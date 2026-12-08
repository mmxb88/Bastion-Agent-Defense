"""Read-only Windows TCP endpoint inventory, one address family per call.

No packet capture, payload access, DNS, connection initiation, or firewall
changes. Owner PID is an OS-reported observation, not a verified identity
or proof of which process sent data. Snapshots can miss short connections.
"""
from dataclasses import dataclass
import ctypes
from ipaddress import ip_address
import socket
import struct
import sys

MAX_ENDPOINTS = 16384
_ROWS = {4: struct.Struct('<I4sI4sII'), 6: struct.Struct('<16sII16sIIII')}
# Windows ABI: DWORD and byte-array members, 4-byte alignment.


@dataclass(frozen=True)
class TcpEndpoint:
    family: int
    local_address: str
    local_port: int
    remote_address: str | None
    remote_port: int | None
    state: int
    owner_pid: int
    local_scope: int = 0
    remote_scope: int = 0


def _limits(family, capacity):
    if (type(family) is not int or family not in (4, 6)
            or type(capacity) is not int or not 1 <= capacity <= MAX_ENDPOINTS):
        raise ValueError('invalid TCP inventory policy')
    return _ROWS[family]


def _port(raw):
    # Only the low 16 bits of the DWORD contain the network-order port.
    return socket.ntohs(raw & 0xffff)


def _parse_table(raw, family, capacity):
    row = _limits(family, capacity)
    if type(raw) is not bytes or not 4 <= len(raw) <= 4 + capacity*row.size:
        raise ValueError('invalid TCP table size')
    count, = struct.unpack_from('<I',raw)
    if count > capacity or 4 + count*row.size > len(raw):
        raise ValueError('incomplete TCP table')
    entries = []
    for index in range(count):
        fields = row.unpack_from(raw, 4 + index*row.size)
        if family == 4:
            state, local, lp, remote, rp, pid = fields
            ls = rs = 0
        else:
            local, ls, lp, remote, rs, rp, state, pid = fields
            ls, rs = socket.ntohl(ls), socket.ntohl(rs)
        if not 1 <= state <= 12:
            raise ValueError('unknown TCP state')
        # Remote fields of listeners are not meaningful.
        entries.append(TcpEndpoint(family, str(ip_address(local)), _port(lp),
            None if state == 2 else str(ip_address(remote)),
            None if state == 2 else _port(rp), state, pid, ls,
            0 if state == 2 else rs))
    return tuple(entries)


def tcp_inventory(*, family=4, capacity=MAX_ENDPOINTS):
    """Bounded GetExtendedTcpTable OWNER_PID_ALL snapshot (IPv4 or IPv6).

    Failure or buffer growth beyond policy is explicit; no partial success.
    A successful empty table is valid. IPv4 and IPv6 calls are not atomic
    with each other or with process snapshots.
    """
    row = _limits(family, capacity)
    if sys.platform != 'win32':
        raise RuntimeError('native Windows required')
    from ctypes import wintypes
    api = ctypes.WinDLL('iphlpapi', use_last_error=True)
    get_table = api.GetExtendedTcpTable
    get_table.argtypes = [ctypes.c_void_p, ctypes.POINTER(wintypes.DWORD),
                         wintypes.BOOL, wintypes.ULONG, ctypes.c_int, wintypes.ULONG]
    get_table.restype = wintypes.DWORD
    af = 2 if family == 4 else 23  # Windows AF_INET / AF_INET6
    size = wintypes.DWORD(0)
    result = get_table(None, ctypes.byref(size), False, af, 5, 0)
    if result != 122:  # ERROR_INSUFFICIENT_BUFFER
        raise OSError(int(result), 'TCP table sizing failed')
    for _ in range(3):
        allocated = int(size.value)
        if not 4 <= allocated <= 4 + capacity*row.size:
            raise RuntimeError('TCP inventory exceeds buffer policy')
        buffer = ctypes.create_string_buffer(allocated)
        result = get_table(buffer, ctypes.byref(size), False, af, 5, 0)
        if result == 122:
            if size.value <= allocated:
                raise RuntimeError('invalid TCP buffer growth')
            continue
        if result != 0:
            raise OSError(int(result), 'TCP inventory unavailable')
        if not 4 <= size.value <= allocated:
            raise RuntimeError('invalid returned TCP table size')
        return _parse_table(buffer.raw[:size.value], family, capacity)
    raise RuntimeError('TCP inventory unstable')
