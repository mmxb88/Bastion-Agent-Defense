"""Candidate user-scoped DPAPI provider; no automatic provisioning or fallback."""
import ctypes
from ctypes import wintypes
import os
from pathlib import Path
import re
import sys

MAX_BLOB = 16384
MAGIC = b'BASTION-SERVICE-SECRET-v1\x00'


def _entropy(sid, name):
    if type(sid) is not str or not re.fullmatch(r'S-1-(?:[0-9]+-)*[0-9]+', sid) or len(sid) > 184:
        raise ValueError('invalid SID')
    if sid in ('S-1-5-18', 'S-1-5-19', 'S-1-5-20'):
        raise ValueError('dedicated identity required')
    if type(name) is not str or not re.fullmatch(r'[A-Za-z0-9_-]{1,80}', name):
        raise ValueError('invalid service name')
    return MAGIC + sid.encode('ascii') + b'\x00' + name.encode('ascii')


def _password(value):
    if type(value) is not bytes or not 16 <= len(value) <= 1024:
        raise ValueError('invalid passphrase length')
    return value


def _native():
    if sys.platform != 'win32' or os.name != 'nt':
        raise RuntimeError('native Windows required')


def _crypt(data, entropy, *, decrypt):
    _native()
    class Blob(ctypes.Structure):
        _fields_ = [('size', wintypes.DWORD), ('data', ctypes.POINTER(ctypes.c_ubyte))]

    def blob(value):
        buf = (ctypes.c_ubyte * len(value)).from_buffer_copy(value)
        return buf, Blob(len(value), ctypes.cast(buf, ctypes.POINTER(ctypes.c_ubyte)))

    crypt = ctypes.WinDLL('crypt32', use_last_error=True)
    kernel = ctypes.WinDLL('kernel32', use_last_error=True)
    call = crypt.CryptUnprotectData if decrypt else crypt.CryptProtectData
    call.argtypes = [ctypes.POINTER(Blob), ctypes.POINTER(wintypes.LPWSTR) if decrypt else wintypes.LPCWSTR,
                     ctypes.POINTER(Blob), ctypes.c_void_p, ctypes.c_void_p,
                     wintypes.DWORD, ctypes.POINTER(Blob)]
    call.restype = wintypes.BOOL
    free = kernel.LocalFree
    free.argtypes = [ctypes.c_void_p]
    free.restype = ctypes.c_void_p
    buf, source = blob(data)
    entropy_buf, extra = blob(entropy)
    out = Blob()
    try:
        # UI_FORBIDDEN only. Never request LOCAL_MACHINE scope.
        if not call(ctypes.byref(source), None, ctypes.byref(extra), None, None, 1, ctypes.byref(out)):
            raise OSError('DPAPI operation refused')
        limit = len(MAGIC) + 1024 if decrypt else MAX_BLOB
        if not out.data or not 0 < out.size <= limit:
            raise ValueError('invalid DPAPI output')
        return ctypes.string_at(out.data, out.size)
    finally:
        ctypes.memset(buf, 0, len(buf))
        if out.data:
            if decrypt:
                ctypes.memset(out.data, 0, out.size)
            free(out.data)


def protect(password, sid, name):
    return _crypt(MAGIC + _password(password), _entropy(sid, name), decrypt=False)


def unprotect(data, sid, name):
    if type(data) is not bytes or not 1 <= len(data) <= MAX_BLOB:
        raise ValueError('invalid protected blob')
    plain = _crypt(data, _entropy(sid, name), decrypt=True)
    if not plain.startswith(MAGIC):
        raise ValueError('invalid secret envelope')
    return _password(plain[len(MAGIC):])


def _identity(sid, name):
    _entropy(sid, name)
    _native()
    from .windows_storage import current_sid
    if current_sid() != sid:
        raise ValueError('service identity mismatch')


def provision(root, sid, name, password):
    """Explicit one-time provisioning in a NEW separate private directory."""
    _identity(sid, name)
    from .windows_storage import create_root
    from .windows_evidence import _write
    data = protect(password, sid, name)
    root = Path(root).absolute()
    create_root(root)
    _write(root, 'secret.dpapi', data)


def provider(root, sid, name):
    """Read-only callable; no interactive prompts, reset or plaintext fallback."""
    _entropy(sid, name)
    root = Path(root).absolute()
    def read():
        _identity(sid, name)
        from .windows_storage import check_root
        from .windows_evidence import _private
        check_root(root)
        if {p.name for p in root.iterdir()} != {'secret.dpapi'}:
            raise ValueError('unexpected secret directory inventory')
        path = root / 'secret.dpapi'
        _private(root, path)
        with path.open('rb') as f:
            return unprotect(f.read(MAX_BLOB + 1), sid, name)
    return read
