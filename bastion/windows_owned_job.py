"""Disposable Windows Job Object lab for a fixed, owned benign worker.

No caller-supplied program, PID, command, job name or remote target. The
worker may attempt to start only a fixed Python child that exits immediately.
Changing the job limit is a trusted laboratory operation, not an authenticated
production enforcement interface. No kill-on-close flag, no breakaway.
"""
from contextlib import contextmanager
import ctypes
import os
import subprocess
import sys
from time import monotonic, sleep

_WORKER = """import subprocess, sys
for command in iter(lambda: sys.stdin.buffer.read(1), b''):
    if command != b'p':
        break
    try:
        result = subprocess.run([sys.executable, '-I', '-c', 'pass'],
                                timeout=3, stdout=subprocess.DEVNULL,
                                stderr=subprocess.DEVNULL)
        answer = b'A' if result.returncode == 0 else b'D'
    except OSError:
        answer = b'D'
    except subprocess.TimeoutExpired:
        answer = b'E'
    sys.stdout.buffer.write(answer)
    sys.stdout.buffer.flush()
"""


class _Job:
    def __init__(self):
        if sys.platform!='win32' or sys.implementation.name!='cpython':
            raise RuntimeError('native Windows CPython required')
        from ctypes import wintypes as w
        api=ctypes.WinDLL('kernel32',use_last_error=True)
        class Limits(ctypes.Structure):
            _fields_=[('process_time',ctypes.c_longlong),('job_time',ctypes.c_longlong),
                      ('flags',w.DWORD),('min_ws',ctypes.c_size_t),
                      ('max_ws',ctypes.c_size_t),('active',w.DWORD),
                      ('affinity',ctypes.c_size_t),('priority',w.DWORD),
                      ('scheduling',w.DWORD)]
        def bind(name,args,result):
            f=getattr(api,name)
            f.argtypes,f.restype=args,result
            return f
        self._limits=Limits
        self._set=bind('SetInformationJobObject',[w.HANDLE,ctypes.c_int,ctypes.c_void_p,w.DWORD],w.BOOL)
        self._query=bind('QueryInformationJobObject',[w.HANDLE,ctypes.c_int,ctypes.c_void_p,w.DWORD,ctypes.POINTER(w.DWORD)],w.BOOL)
        self._assign=bind('AssignProcessToJobObject',[w.HANDLE,w.HANDLE],w.BOOL)
        self._member=bind('IsProcessInJob',[w.HANDLE,w.HANDLE,ctypes.POINTER(w.BOOL)],w.BOOL)
        self._critical=bind('IsProcessCritical',[w.HANDLE,ctypes.POINTER(w.BOOL)],w.BOOL)
        self._get_pid=bind('GetProcessId',[w.HANDLE],w.DWORD)
        self._bool=w.BOOL
        self._close=bind('CloseHandle',[w.HANDLE],w.BOOL)
        self._peek=bind('PeekNamedPipe',[w.HANDLE,ctypes.c_void_p,w.DWORD,ctypes.c_void_p,ctypes.POINTER(w.DWORD),ctypes.c_void_p],w.BOOL)
        self._dword=w.DWORD
        create=bind('CreateJobObjectW',[ctypes.c_void_p,w.LPCWSTR],w.HANDLE)
        self._handle=create(None,None)
        if not self._handle:
            raise ctypes.WinError(ctypes.get_last_error())
        self._child=None
        self._fault=False

    def _limit(self,count):
        if count not in (1,2) or self._fault or not self._handle:
            raise RuntimeError('invalid job state')
        limits=self._limits()
        limits.flags=8
        limits.active=count
        try:
            if not self._set(self._handle,2,ctypes.byref(limits),ctypes.sizeof(limits)):
                raise ctypes.WinError(ctypes.get_last_error())
            self._verify_limit(count)
        except Exception:
            self._fault=True
            raise

    def _verify_limit(self,count):
        actual=self._limits()
        if not self._query(self._handle,2,ctypes.byref(actual),ctypes.sizeof(actual),None):
            raise ctypes.WinError(ctypes.get_last_error())
        if actual.flags!=8 or actual.active!=count:
            raise RuntimeError('job limit verification failed')

    def _verify_noncritical(self):
        """Read-only safety check on the retained worker handle, never a PID lookup."""
        try:
            if self._child is None or self._child.poll() is not None:
                raise RuntimeError('owned worker unavailable')
            handle=int(self._child._handle)
            pid=self._get_pid(handle)
            if pid!=self._child.pid or pid in (0,4,os.getpid(),os.getppid()):
                raise RuntimeError('protected or uncertain worker identity')
            critical=self._bool()
            if not self._critical(handle,ctypes.byref(critical)):
                raise ctypes.WinError(ctypes.get_last_error())
            if critical.value:
                raise RuntimeError('critical worker refused')
        except Exception:
            self._fault=True
            raise

    def verify(self,restricted):
        """Read back expected native limit and exact retained worker membership."""
        if (type(restricted) is not bool or self._fault or not self._handle
                or self._child is None or self._child.poll() is not None):
            raise RuntimeError('owned job unavailable')
        try:
            self._verify_noncritical()
            member=self._bool()
            if not self._member(int(self._child._handle),self._handle,ctypes.byref(member)):
                raise ctypes.WinError(ctypes.get_last_error())
            if not member.value:
                raise RuntimeError('owned worker membership mismatch')
            self._verify_limit(1 if restricted else 2)
        except Exception:
            self._fault=True
            raise

    def _start(self):
        self._limit(2)
        self._child=subprocess.Popen([sys.executable,'-I','-c',_WORKER],
            stdin=subprocess.PIPE,stdout=subprocess.PIPE,stderr=subprocess.DEVNULL)
        # CPython's retained process handle refers to this exact newly created
        # kernel object. No PID lookup or attachment to existing processes.
        self._verify_noncritical()
        if self._child.poll() is not None or not self._assign(self._handle,int(self._child._handle)):
            raise RuntimeError('owned worker job assignment failed')
        self.verify(False)

    def restrict(self,enabled):
        if type(enabled) is not bool or self._child is None or self._child.poll() is not None:
            raise ValueError('invalid owned worker restriction')
        self._verify_noncritical()
        self._limit(1 if enabled else 2)

    def probe(self):
        """One benign descendant attempt; synchronous trusted caller only."""
        if self._fault or not self._handle or self._child is None or self._child.poll() is not None:
            raise RuntimeError('owned worker unavailable')
        import msvcrt
        child=self._child
        try:
            child.stdin.write(b'p')
            child.stdin.flush()
            deadline=monotonic()+5
            while monotonic()<deadline:
                available=self._dword()
                if not self._peek(msvcrt.get_osfhandle(child.stdout.fileno()),None,0,None,ctypes.byref(available),None):
                    raise ctypes.WinError(ctypes.get_last_error())
                if available.value:
                    if available.value!=1:
                        raise RuntimeError('invalid worker response')
                    answer=child.stdout.read(1)
                    if answer not in (b'A',b'D'):
                        raise RuntimeError('worker probe failed')
                    return 'allowed' if answer==b'A' else 'denied'
                sleep(.01)
            raise TimeoutError('worker probe timed out')
        except Exception:
            self._fault=True
            raise

    def _cleanup(self):
        child=self._child
        try:
            if child is not None:
                try:
                    child.stdin.close()
                    try:
                        child.wait(timeout=5)
                    except subprocess.TimeoutExpired:
                        # Cleanup only the fixed worker we own, never other PIDs.
                        self._verify_noncritical()
                        child.terminate()
                        child.wait(timeout=5)
                finally:
                    child.stdout.close()
        finally:
            if self._handle:
                handle,self._handle=self._handle,None
                if not self._close(handle):
                    raise ctypes.WinError(ctypes.get_last_error())


@contextmanager
def owned_job_lab():
    """Fresh unnamed native job; fixed worker, closed on every exit."""
    job=_Job()
    try:
        job._start()
        yield job
    finally:
        job._cleanup()
