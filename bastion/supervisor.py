"""Passive independent process and loopback HTTP readiness probe."""
from dataclasses import dataclass
from http.client import HTTPConnection, HTTPException
from subprocess import Popen
import math


@dataclass(frozen=True)
class Health:
    status: str
    http_status: int | None = None
    exit_code: int | None = None


def probe(process, port, *, timeout=0.5):
    """Sample a supervisor-owned child and fixed loopback health endpoint.

    No restart, process termination, remote targets or enforcement changes.
    Socket timeout is per I/O operation, not an absolute deadline.
    """
    if not isinstance(process, Popen) or type(port) is not int or not 1 <= port <= 65535:
        raise ValueError('invalid process or port')
    if type(timeout) not in (int, float) or not math.isfinite(timeout) or not 0 < timeout <= 5:
        raise ValueError('invalid timeout')
    code = process.poll()
    if code is not None:
        return Health('process_exited', exit_code=code)
    connection = HTTPConnection('127.0.0.1', port, timeout=timeout)
    try:
        connection.request('GET', '/healthz', headers={'Connection': 'close'})
        with connection.getresponse() as response:
            status = response.status
        result = Health('healthy' if status == 204 else 'unexpected_status', http_status=status)
    except (OSError, HTTPException):
        result = Health('transport_unavailable')
    finally:
        connection.close()
    code = process.poll()
    return Health('process_exited', exit_code=code) if code is not None else result
