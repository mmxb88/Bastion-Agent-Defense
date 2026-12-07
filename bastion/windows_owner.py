"""Isolated Windows token-owner qualification. Never change host account policy."""
import argparse
from contextlib import contextmanager
import ctypes
from ctypes import wintypes
import json
import sys
from .windows_acl import _native
from .windows_storage import diagnostic

class TokenOwner(ctypes.Structure):
    _fields_=[('Owner',ctypes.c_void_p)]

def _apis():
    _native()
    a=ctypes.WinDLL('advapi32',use_last_error=True)
    k=ctypes.WinDLL('kernel32',use_last_error=True)
    specs=[
        (a.OpenProcessToken,[wintypes.HANDLE,wintypes.DWORD,ctypes.POINTER(wintypes.HANDLE)],wintypes.BOOL),
        (a.GetTokenInformation,[wintypes.HANDLE,ctypes.c_int,ctypes.c_void_p,wintypes.DWORD,ctypes.POINTER(wintypes.DWORD)],wintypes.BOOL),
        (a.SetTokenInformation,[wintypes.HANDLE,ctypes.c_int,ctypes.c_void_p,wintypes.DWORD],wintypes.BOOL),
        (a.EqualSid,[ctypes.c_void_p,ctypes.c_void_p],wintypes.BOOL),
        (k.GetCurrentProcess,[],wintypes.HANDLE),
        (k.CloseHandle,[wintypes.HANDLE],wintypes.BOOL),
    ]
    for f,args,result in specs: f.argtypes=args; f.restype=result
    return a,k

def _ok(value):
    if not value: raise ctypes.WinError(ctypes.get_last_error())

def _info(a,token,kind):
    size=wintypes.DWORD()
    a.GetTokenInformation(token,kind,None,0,ctypes.byref(size))
    if not 0<size.value<=65536: raise RuntimeError('invalid token information size')
    buf=ctypes.create_string_buffer(size.value)
    _ok(a.GetTokenInformation(token,kind,buf,len(buf),ctypes.byref(size)))
    return buf

def _sid(buf):
    # Both TOKEN_USER and TOKEN_OWNER start with a SID pointer.
    return ctypes.cast(buf,ctypes.POINTER(TokenOwner)).contents.Owner

def _set_owner(a,token,sid):
    value=TokenOwner(sid)
    _ok(a.SetTokenInformation(token,4,ctypes.byref(value),ctypes.sizeof(value)))

@contextmanager
def user_as_default_owner():
    """Process-wide change, only for an isolated disposable diagnostic process."""
    a,k=_apis()
    token=wintypes.HANDLE()
    _ok(a.OpenProcessToken(k.GetCurrentProcess(),0x0008|0x0080,ctypes.byref(token)))
    try:
        user=_info(a,token,1)
        original=_info(a,token,4)
        same=bool(a.EqualSid(_sid(user),_sid(original)))
        _set_owner(a,token,_sid(user))
        try:
            current=_info(a,token,4)
            if not a.EqualSid(_sid(user),_sid(current)):
                raise RuntimeError('default owner did not change')
            yield same
        finally:
            _set_owner(a,token,_sid(original))
            restored=_info(a,token,4)
            if not a.EqualSid(_sid(original),_sid(restored)):
                raise RuntimeError('default owner restoration failed')
    finally:
        _ok(k.CloseHandle(token))

def owner_diagnostic():
    with user_as_default_owner() as original_matches:
        report=diagnostic()
        if not all(report['owner_matches_current_identity'].values()):
            raise RuntimeError('SQLite file owner does not match token user')
    return dict(report,initial_default_owner_matches_user=original_matches,
                default_owner_restored=True)

def main(argv=None):
    argparse.ArgumentParser(description='Disposable Windows SQLite owner diagnostic').parse_args(argv)
    try:
        print(json.dumps(owner_diagnostic(),sort_keys=True),flush=True)
    except (OSError,ValueError,RuntimeError):
        print('Windows owner diagnostic failed or refused',file=sys.stderr)
        return 2
    return 0

if __name__=='__main__':
    raise SystemExit(main())
