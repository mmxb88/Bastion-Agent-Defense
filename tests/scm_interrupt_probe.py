"""Terminate only the unique disposable SCM fixture after RUNNING.

No arbitrary PID argument, process-tree termination or host policy change.
The test runner owns the temporary registration and validates its PID twice.
"""
import ctypes
from ctypes import wintypes
import os
from pathlib import Path
import re
import subprocess
import sys


def interrupt(sc, name, executable):
    if (sys.platform != 'win32' or os.environ.get('GITHUB_ACTIONS') != 'true'
            or os.environ.get('BASTION_SCM_COMBINED') != '1'
            or not re.fullmatch(r'BastionScmLab[0-9a-f]{32}', name)):
        raise RuntimeError('disposable combined SCM opt-in required')

    def running_pid():
        p = subprocess.run([sc, 'queryex', name], capture_output=True,
                           text=True, timeout=15, check=True)
        state = re.search(r'(?m)^\s*STATE\s*:\s*(\d+)', p.stdout)
        pid = re.search(r'(?m)^\s*PID\s*:\s*(\d+)', p.stdout)
        kind = re.search(r'(?m)^\s*TYPE\s*:\s*10\s+WIN32_OWN_PROCESS', p.stdout)
        if not state or state.group(1) != '4' or not pid or not kind:
            raise RuntimeError('unique own-process service not running')
        n = int(pid.group(1))
        if n <= 4 or n == os.getpid():
            raise RuntimeError('invalid service PID')
        return n

    pid = running_pid()
    k = ctypes.WinDLL('kernel32', use_last_error=True)
    k.OpenProcess.argtypes = [wintypes.DWORD, wintypes.BOOL, wintypes.DWORD]
    k.OpenProcess.restype = wintypes.HANDLE
    k.QueryFullProcessImageNameW.argtypes = [wintypes.HANDLE, wintypes.DWORD,
                                             wintypes.LPWSTR, ctypes.POINTER(wintypes.DWORD)]
    k.QueryFullProcessImageNameW.restype = wintypes.BOOL
    k.TerminateProcess.argtypes = [wintypes.HANDLE, wintypes.UINT]
    k.TerminateProcess.restype = wintypes.BOOL
    k.WaitForSingleObject.argtypes = [wintypes.HANDLE, wintypes.DWORD]
    k.WaitForSingleObject.restype = wintypes.DWORD
    k.CloseHandle.argtypes = [wintypes.HANDLE]
    k.CloseHandle.restype = wintypes.BOOL
    handle = k.OpenProcess(0x00100000 | 0x1000 | 0x0001, False, pid)
    if not handle:
        raise ctypes.WinError(ctypes.get_last_error())
    try:
        size = wintypes.DWORD(32768)
        buf = ctypes.create_unicode_buffer(size.value)
        if not k.QueryFullProcessImageNameW(handle, 0, buf, ctypes.byref(size)):
            raise ctypes.WinError(ctypes.get_last_error())
        if Path(buf.value).resolve(strict=True) != Path(executable).resolve(strict=True):
            raise RuntimeError('unexpected service executable')
        if running_pid() != pid or k.WaitForSingleObject(handle, 0) != 258:
            raise RuntimeError('service process changed before interruption')
        # The retained handle pins the verified process object. Do not
        # terminate by a separately resolved PID or any child processes.
        if not k.TerminateProcess(handle, 91):
            raise ctypes.WinError(ctypes.get_last_error())
        if k.WaitForSingleObject(handle, 15000) != 0:
            raise RuntimeError('fixture termination not confirmed')
    finally:
        if not k.CloseHandle(handle):
            raise ctypes.WinError(ctypes.get_last_error())
