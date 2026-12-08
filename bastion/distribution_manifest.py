"""Deterministic inventory of an explicitly trusted package staging directory.

The manifest detects file additions, removals and changes. Its SHA-256 must be
pinned through a trusted release channel; a self-generated manifest is not
publisher authentication. The source must remain stable throughout verification.
"""
import hashlib
import json
import os
from pathlib import Path
import re
import stat
from contextlib import contextmanager

_MAX_FILES=20000
_MAX_BYTES=512*1024*1024
_MAX_MANIFEST=8*1024*1024


def _regular(path,directory=False):
    st=path.lstat()
    if (getattr(st,'st_file_attributes',0)&0x400
            or not (stat.S_ISDIR(st.st_mode) if directory else stat.S_ISREG(st.st_mode))
            or (not directory and st.st_nlink!=1)):
        raise ValueError('linked or unsupported distribution path')
    return st


def _walk_error(error):
    raise error


@contextmanager
def _open_read(path):
    """Windows native read handle: no reparse traversal, write or delete sharing.

    Compare handle metadata with the same API before and after the read.
    Do not compare cached pathname timestamps with Windows CRT fstat timestamps.
    The trusted-parent requirement still applies.
    """
    if os.name!='nt':
        with path.open('rb') as f:
            yield f,None
        return
    import ctypes
    from ctypes import wintypes
    import msvcrt
    api=ctypes.WinDLL('kernel32',use_last_error=True)
    create=api.CreateFileW
    create.argtypes=[wintypes.LPCWSTR,wintypes.DWORD,wintypes.DWORD,ctypes.c_void_p,
                     wintypes.DWORD,wintypes.DWORD,wintypes.HANDLE]
    create.restype=wintypes.HANDLE
    close=api.CloseHandle
    close.argtypes=[wintypes.HANDLE]
    close.restype=wintypes.BOOL
    class Info(ctypes.Structure):
        _fields_=[('attrs',wintypes.DWORD),('creation',wintypes.FILETIME),
                  ('access',wintypes.FILETIME),('write',wintypes.FILETIME),
                  ('volume',wintypes.DWORD),('high',wintypes.DWORD),
                  ('low',wintypes.DWORD),('links',wintypes.DWORD),
                  ('index_high',wintypes.DWORD),('index_low',wintypes.DWORD)]
    inspect=api.GetFileInformationByHandle
    inspect.argtypes=[wintypes.HANDLE,ctypes.POINTER(Info)]
    inspect.restype=wintypes.BOOL
    handle=create(str(path),0x80000000,1,None,3,0x00200000,None)
    if not handle or handle==ctypes.c_void_p(-1).value:
        raise OSError('distribution read handle unavailable')
    def signature():
        info=Info()
        if not inspect(handle,ctypes.byref(info)) or info.attrs&(0x400|0x10) or info.links!=1:
            raise ValueError('unsupported distribution handle')
        return (info.volume,info.index_high,info.index_low,
                (info.high<<32)|info.low,info.write.dwHighDateTime,
                info.write.dwLowDateTime,info.creation.dwHighDateTime,
                info.creation.dwLowDateTime)
    try:
        before=signature()
        fd=msvcrt.open_osfhandle(handle,os.O_RDONLY|os.O_BINARY)
    except BaseException:
        close(handle)
        raise
    try:
        f=os.fdopen(fd,'rb')
    except BaseException:
        os.close(fd)
        raise
    with f:
        yield f,before
        if signature()!=before:
            raise ValueError('distribution handle changed during read')


def _signature(value):
    return (value.st_dev,value.st_ino,value.st_size,
            value.st_mtime_ns,value.st_ctime_ns)


def inventory(root):
    root=Path(root)
    if not root.is_absolute() or root.resolve(strict=True)!=root:
        raise ValueError('absolute unaliased distribution root required')
    _regular(root,True)
    entries=[]
    seen=set()
    total=0
    for base,dirs,files in os.walk(root,followlinks=False,onerror=_walk_error):
        for name in dirs:
            _regular(Path(base)/name,True)
        for name in files:
            path=Path(base)/name
            relative=path.relative_to(root).as_posix()
            if (len(relative)>1024 or relative.casefold() in seen
                    or any(not re.fullmatch(r'[A-Za-z0-9_.+ -]+',p)
                           or p.endswith((' ','.')) or p in ('.','..')
                           for p in relative.split('/'))):
                raise ValueError('invalid or colliding distribution path')
            seen.add(relative.casefold())
            st=_regular(path)
            total+=st.st_size
            if len(entries)>=_MAX_FILES or total>_MAX_BYTES:
                raise ValueError('distribution inventory exceeds limits')
            digest=hashlib.sha256()
            count=0
            with _open_read(path) as (f,native):
                if native is None:
                    opened=os.fstat(f.fileno())
                    if not stat.S_ISREG(opened.st_mode) or opened.st_nlink!=1 or _signature(opened)!=_signature(st):
                        raise ValueError('distribution identity changed before read')
                elif native[3]!=st.st_size:
                    raise ValueError('distribution size changed before read')
                while chunk:=f.read(65536):
                    count+=len(chunk)
                    if count>st.st_size:
                        raise ValueError('distribution file changed during read')
                    digest.update(chunk)
                if native is None and _signature(os.fstat(f.fileno()))!=_signature(st):
                    raise ValueError('distribution file changed during read')
                after=_regular(path)
                if count!=st.st_size or _signature(after)!=_signature(st):
                    raise ValueError('distribution file changed during read')
            entries.append(dict(path=relative,size=count,sha256=digest.hexdigest()))
    if not entries:
        raise ValueError('empty distribution')
    return (json.dumps(dict(schema=1,files=sorted(entries,key=lambda e:e['path'])),
                       sort_keys=True,separators=(',',':'))+'\n').encode('ascii')


def verify(root,manifest,pinned_sha256):
    if (type(manifest) is not bytes or not 1<=len(manifest)<=_MAX_MANIFEST
            or type(pinned_sha256) is not str
            or not re.fullmatch(r'[0-9a-f]{64}',pinned_sha256)):
        raise ValueError('invalid distribution manifest or digest')
    if hashlib.sha256(manifest).hexdigest()!=pinned_sha256:
        raise ValueError('distribution manifest digest mismatch')
    if inventory(root)!=manifest:
        raise ValueError('distribution contents mismatch')
    return True
