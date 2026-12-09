"""Explicit local protected-file policy, authenticated by an external SHA-256 pin.

The trusted administrator supplies the policy bytes and reference digests.
Never derive expected digests from the current machine or update the policy.
The pin must come from a separately trusted configuration, not this file.
"""
import json
from hashlib import sha256
from pathlib import Path,PureWindowsPath
import os
import re
from .distribution_manifest import _regular,_open_read,_signature
from .protected_file_review import ProtectedFileMonitor,_MAX_FILES

MAX_POLICY=65536


def _unique(pairs):
    result={}
    for key,value in pairs:
        if key in result:
            raise ValueError('duplicate policy field')
        result[key]=value
    return result


def decode_policy(raw,pin,*,policy_check=None):
    if (type(raw) is not bytes or not 1<=len(raw)<=MAX_POLICY
            or type(pin) is not str or not re.fullmatch(r'[0-9a-f]{64}',pin)
            or sha256(raw).hexdigest()!=pin):
        raise ValueError('protected policy pin refused')
    data=json.loads(raw.decode('utf-8'),object_pairs_hook=_unique)
    if (type(data) is not dict or type(data.get('schema')) is not int
            or data['schema'] not in (1,2)
            or set(data)!=({'schema','root','files'} if data['schema']==1 else
                           {'schema','root','files','critical_files'})
            or type(data['root']) is not str or not 1<=len(data['root'])<=1024
            or any(ord(c)<32 for c in data['root'])
            or type(data['files']) is not dict or not 1<=len(data['files'])<=_MAX_FILES):
        raise ValueError('invalid protected policy')
    root=Path(data['root'])
    if not root.is_absolute() or root==root.parent or '..' in root.parts:
        raise ValueError('explicit non-root local directory required')
    if os.name=='nt':
        win=PureWindowsPath(data['root'])
        if not re.fullmatch(r'[A-Za-z]:',win.drive):
            raise ValueError('local drive required')
    # Monitor validates path grammar, digest format, collisions and root shape.
    critical=data.get('critical_files',[])
    if type(critical) is not list or (data['schema']==2 and not critical):
        raise ValueError('explicit critical files required in schema 2')
    return ProtectedFileMonitor(root,data['files'],policy_check=policy_check,
                                critical_files=critical)


def _read_policy_bytes(path):
    path=Path(path)
    if not path.is_absolute() or path.resolve(strict=True)!=path:
        raise ValueError('unaliased policy path required')
    st=_regular(path)
    if not 1<=st.st_size<=MAX_POLICY:
        raise ValueError('invalid policy size')
    with _open_read(path) as (f,native):
        if native is None and _signature(os.fstat(f.fileno()))!=_signature(st):
            raise ValueError('policy identity changed')
        if native is not None and native[3]!=st.st_size:
            raise ValueError('policy size changed')
        raw=f.read(MAX_POLICY+1)
        if len(raw)!=st.st_size or _signature(_regular(path))!=_signature(st):
            raise ValueError('policy changed during read')
        if native is None and _signature(os.fstat(f.fileno()))!=_signature(st):
            raise ValueError('policy changed during read')
    return raw


def _read_pinned_bytes(path,pin):
    raw=_read_policy_bytes(path)
    if type(pin) is not str or not re.fullmatch(r'[0-9a-f]{64}',pin) or sha256(raw).hexdigest()!=pin:
        raise ValueError('protected policy pin refused')
    return raw


def read_policy(path,pin):
    raw=_read_pinned_bytes(path,pin)
    decode_policy(raw,pin)
    return raw


def load_policy(path,pin):
    path=Path(path)
    raw=_read_pinned_bytes(path,pin)
    def check():
        return _read_pinned_bytes(path,pin)==raw
    return decode_policy(raw,pin,policy_check=check)
