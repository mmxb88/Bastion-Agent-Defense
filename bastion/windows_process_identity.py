"""Read-only process instance identity for an explicitly selected Windows PID.

This is not an authentication token. A query describes the opened kernel
process object, not a previous Toolhelp row. Do not join snapshot metadata
to this identity as if they were obtained atomically. No privilege elevation,
memory access, command line, path collection or termination.
"""
from dataclasses import dataclass
import sys


def _pid(pid):
    if type(pid) is not int or not 0 < pid < 2**32:
        raise ValueError('invalid process identifier')


@dataclass(frozen=True)
class ProcessIdentity:
    pid: int
    created_100ns: int

    def __post_init__(self):
        _pid(self.pid)
        if type(self.created_100ns) is not int or not 0 < self.created_100ns < 2**64:
            raise ValueError('invalid creation timestamp')


def relation(previous, current):
    """Compare observations on the same host/boot; never authorize by PID."""
    if previous is None or current is None:
        if any(x is not None and type(x) is not ProcessIdentity for x in (previous, current)):
            raise ValueError('invalid process identity')
        return 'uncertain'
    if type(previous) is not ProcessIdentity or type(current) is not ProcessIdentity:
        raise ValueError('invalid process identity')
    if previous.pid != current.pid:
        return 'different_pid'
    return 'same_observed_instance' if previous == current else 'different_creation'


def inspect_identity(pid):
    """Query creation FILETIME using only PROCESS_QUERY_LIMITED_INFORMATION.

    OS access denial or query failure raises; no fallback to PID-only identity.
    A successful query may refer to an already exited process object and is
    not a liveness guarantee. Exit FILETIME is undefined for a live process.
    """
    _pid(pid)
    if sys.platform != 'win32':
        raise RuntimeError('native Windows required')
    import ctypes
    from ctypes import wintypes
    api = ctypes.WinDLL('kernel32', use_last_error=True)
    open_process = api.OpenProcess
    open_process.argtypes = [wintypes.DWORD, wintypes.BOOL, wintypes.DWORD]
    open_process.restype = wintypes.HANDLE
    get_pid = api.GetProcessId
    get_pid.argtypes = [wintypes.HANDLE]
    get_pid.restype = wintypes.DWORD
    get_times = api.GetProcessTimes
    get_times.argtypes = [wintypes.HANDLE] + [ctypes.POINTER(wintypes.FILETIME)] * 4
    get_times.restype = wintypes.BOOL
    close = api.CloseHandle
    close.argtypes = [wintypes.HANDLE]
    close.restype = wintypes.BOOL
    handle = open_process(0x1000, False, pid)
    if not handle:
        raise ctypes.WinError(ctypes.get_last_error())
    try:
        actual = get_pid(handle)
        if actual != pid:
            raise RuntimeError('process identity unavailable')
        created, exited, kernel, user = (wintypes.FILETIME() for _ in range(4))
        if not get_times(handle, ctypes.byref(created), ctypes.byref(exited),
                         ctypes.byref(kernel), ctypes.byref(user)):
            raise ctypes.WinError(ctypes.get_last_error())
        # GetProcessTimes does not define the exit value for a live process.
        # Do not infer liveness from this output.
        stamp = (int(created.dwHighDateTime) << 32) | int(created.dwLowDateTime)
        return ProcessIdentity(pid, stamp)
    finally:
        if not close(handle):
            raise ctypes.WinError(ctypes.get_last_error())
