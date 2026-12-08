"""Read-only native Windows process inventory.

PID and parent PID are snapshot observations, not authenticated identities.
No command lines, paths, credentials, process handles, network, or termination.
An incomplete inventory is an error, never an empty successful sample.
"""
from dataclasses import dataclass
import sys

MAX_PROCESSES = 8192


@dataclass(frozen=True)
class ProcessSample:
    pid: int
    parent_pid: int
    image: str

    def __post_init__(self):
        if (type(self.pid) is not int or type(self.parent_pid) is not int
                or not 0 <= self.pid < 2**32 or not 0 <= self.parent_pid < 2**32
                or type(self.image) is not str or not 0 < len(self.image) <= 259
                or not self.image.isprintable() or '/' in self.image or '\\' in self.image):
            raise ValueError('invalid process sample')


def inventory(*, capacity=MAX_PROCESSES):
    """One bounded Toolhelp snapshot, with explicit failure on overflow."""
    if type(capacity) is not int or not 1 <= capacity <= MAX_PROCESSES:
        raise ValueError('invalid process inventory capacity')
    if sys.platform != 'win32':
        raise RuntimeError('native Windows required')
    import ctypes
    from ctypes import wintypes

    class Entry(ctypes.Structure):
        _fields_ = [
            ('dwSize', wintypes.DWORD), ('cntUsage', wintypes.DWORD),
            ('th32ProcessID', wintypes.DWORD), ('th32DefaultHeapID', ctypes.c_size_t),
            ('th32ModuleID', wintypes.DWORD), ('cntThreads', wintypes.DWORD),
            ('th32ParentProcessID', wintypes.DWORD), ('pcPriClassBase', wintypes.LONG),
            ('dwFlags', wintypes.DWORD), ('szExeFile', wintypes.WCHAR * 260),
        ]

    api = ctypes.WinDLL('kernel32', use_last_error=True)
    create = api.CreateToolhelp32Snapshot
    create.argtypes = [wintypes.DWORD, wintypes.DWORD]
    create.restype = wintypes.HANDLE
    first, next_entry = api.Process32FirstW, api.Process32NextW
    for call in (first, next_entry):
        call.argtypes = [wintypes.HANDLE, ctypes.POINTER(Entry)]
        call.restype = wintypes.BOOL
    close = api.CloseHandle
    close.argtypes = [wintypes.HANDLE]
    close.restype = wintypes.BOOL
    handle = create(0x00000002, 0)
    if handle is None or handle == ctypes.c_void_p(-1).value:
        raise ctypes.WinError(ctypes.get_last_error())
    try:
        entry = Entry()
        entry.dwSize = ctypes.sizeof(entry)
        if not first(handle, ctypes.byref(entry)):
            raise ctypes.WinError(ctypes.get_last_error())
        samples = {}
        while True:
            sample = ProcessSample(int(entry.th32ProcessID), int(entry.th32ParentProcessID),
                                   entry.szExeFile)
            if sample.pid in samples or len(samples) >= capacity:
                raise RuntimeError('process inventory incomplete')
            samples[sample.pid] = sample
            entry.dwSize = ctypes.sizeof(entry)
            if not next_entry(handle, ctypes.byref(entry)):
                if ctypes.get_last_error() != 18:  # ERROR_NO_MORE_FILES
                    raise ctypes.WinError(ctypes.get_last_error())
                break
        return tuple(samples[pid] for pid in sorted(samples))
    finally:
        if not close(handle):
            raise ctypes.WinError(ctypes.get_last_error())
