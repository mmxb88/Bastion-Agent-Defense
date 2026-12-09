"""Read-only integrity review of explicitly selected local application files.

Expected digests must be supplied by a trusted administrator or release
channel. No enrollment from current host contents, system-wide scan,
remediation, or automatic reference update. Trusted parent directories
are required; linked files are unsupported. Missing or changed files are
review findings, not evidence of malicious intent.
"""
from dataclasses import dataclass
from hashlib import sha256
from math import isfinite
from pathlib import Path,PurePosixPath
import os
import re
import stat
from threading import Lock
from time import perf_counter
from .distribution_manifest import _regular,_open_read,_signature

_MAX_FILES=64
_MAX_FILE=32*1024*1024
_MAX_TOTAL=128*1024*1024


@dataclass(frozen=True)
class ProtectedFileReview:
    status:str
    matched:int=0
    changed:int=0
    missing:int=0
    unavailable:int=0
    policy_fault:bool=False
    critical_drift:int=0


def _path(root,name):
    if (type(name) is not str or not 1<=len(name)<=512
            or any(not re.fullmatch(r'[A-Za-z0-9_.+ -]+',p)
                   or p in ('.','..') or p.endswith((' ','.'))
                   or re.fullmatch(r'(?i:CON|PRN|AUX|NUL|COM[0-9]|LPT[0-9])',p.split('.')[0])
                   for p in name.split('/'))):
        raise ValueError('invalid protected relative path')
    parts=PurePosixPath(name).parts
    target=root.joinpath(*parts)
    return target


def _digest(path,remaining):
    st=_regular(path)
    if st.st_size>min(_MAX_FILE,remaining):
        raise ValueError('protected file exceeds size policy')
    digest=sha256()
    count=0
    with _open_read(path) as (f,native):
        if native is None:
            opened=os.fstat(f.fileno())
            if not stat.S_ISREG(opened.st_mode) or opened.st_nlink!=1 or _signature(opened)!=_signature(st):
                raise ValueError('protected file identity uncertain')
        elif native[3]!=st.st_size:
            raise ValueError('protected file size uncertain')
        while count<st.st_size:
            chunk=f.read(min(65536,st.st_size-count))
            if not chunk:
                break
            count+=len(chunk)
            digest.update(chunk)
        if native is None and _signature(os.fstat(f.fileno()))!=_signature(st):
            raise ValueError('protected file changed during observation')
        if count!=st.st_size or _signature(_regular(path))!=_signature(st):
            raise ValueError('protected file changed during observation')
    return digest.hexdigest(),count


class ProtectedFileMonitor:
    def __init__(self,root,expected,*,clock=perf_counter,max_duration=10,policy_check=None,critical_files=()):
        root=Path(root)
        if not root.is_absolute() or root.resolve(strict=True)!=root:
            raise ValueError('absolute unaliased trusted root required')
        _regular(root,True)
        if (type(expected) is not dict or not 1<=len(expected)<=_MAX_FILES
                or (policy_check is not None and not callable(policy_check))
                or not callable(clock) or type(max_duration) not in (int,float)
                or not isfinite(max_duration) or not .01<=max_duration<=60):
            raise ValueError('invalid protected-file policy')
        paths={}
        seen=set()
        for name,digest in expected.items():
            path=_path(root,name)
            if name.casefold() in seen or type(digest) is not str or not re.fullmatch(r'[0-9a-f]{64}',digest):
                raise ValueError('invalid or duplicate protected-file pin')
            seen.add(name.casefold())
            paths[path]=digest
        if (type(critical_files) not in (list,tuple) or len(critical_files)>len(expected)
                or any(type(name) is not str or name not in expected for name in critical_files)
                or len(set(critical_files))!=len(critical_files)):
            raise ValueError('invalid critical-file selection')
        self._critical=frozenset(_path(root,name) for name in critical_files)
        self._root,self._paths=root,paths
        self._clock,self._duration=clock,max_duration
        self._lock=Lock()
        self._last=None
        self._policy_check=policy_check
        self._policy_fault=False

    def _check_policy(self):
        if self._policy_fault:
            return False
        if self._policy_check is not None:
            try:
                if self._policy_check() is not True:
                    raise ValueError('policy check refused')
            except Exception:
                self._policy_fault=True
        return not self._policy_fault

    def _check_time(self,start,previous):
        now=self._clock()
        if (type(now) not in (int,float) or not isfinite(now)
                or now<previous or now-start>self._duration):
            raise ValueError('observation timing uncertain')
        return now

    def poll(self):
        with self._lock:
            if self._policy_fault:
                return ProtectedFileReview('unavailable',unavailable=len(self._paths),policy_fault=True)
            matched=changed=missing=unavailable=total=critical_drift=0
            try:
                start=self._clock()
                if (type(start) not in (float,int) or not isfinite(start) or start<0
                        or (self._last is not None and start<self._last)):
                    raise ValueError('invalid observation clock')
                previous=start
                if not self._check_policy():
                    return ProtectedFileReview('unavailable',unavailable=len(self._paths),policy_fault=True)
                if self._policy_check is not None:
                    previous=self._check_time(start,previous)
                _regular(self._root,True)
                if self._root.resolve(strict=True)!=self._root:
                    raise ValueError('root alias')
                for index,(path,expected) in enumerate(self._paths.items()):
                    # Do not admit another file after a deadline or clock fault.
                    # Already confirmed findings survive this cycle failure.
                    if index:
                        previous=self._check_time(start,previous)
                    try:
                        try:
                            for parent in reversed(path.parents):
                                if self._root in parent.parents:
                                    _regular(parent,True)
                            st=_regular(path)
                        except FileNotFoundError:
                            missing+=1
                            critical_drift+=int(path in self._critical)
                            continue
                        if st.st_size>_MAX_FILE or total+st.st_size>_MAX_TOTAL:
                            raise ValueError('total protected-file budget exceeded')
                        # Charge the reservation even if a later read fails.
                        total+=st.st_size
                        actual,size=_digest(path,st.st_size)
                        if actual==expected:
                            matched+=1
                        else:
                            changed+=1
                            critical_drift+=int(path in self._critical)
                    except Exception:
                        unavailable+=1
                previous=self._check_time(start,previous)
                self._last=previous
            except Exception:
                self._check_policy()
                return ProtectedFileReview('unavailable',changed=changed,missing=missing,
                    unavailable=len(self._paths)-changed-missing,policy_fault=self._policy_fault,
                    critical_drift=critical_drift)
            if not self._check_policy():
                return ProtectedFileReview('unavailable',changed=changed,missing=missing,
                    unavailable=len(self._paths)-changed-missing,policy_fault=True,
                    critical_drift=critical_drift)
            if self._policy_check is not None:
                try:
                    self._last=self._check_time(start,previous)
                except Exception:
                    return ProtectedFileReview('unavailable',changed=changed,missing=missing,
                        unavailable=len(self._paths)-changed-missing,critical_drift=critical_drift)
            status='unavailable' if unavailable else 'review' if changed or missing else 'matched'
            return ProtectedFileReview(status,matched,changed,missing,unavailable,
                                       critical_drift=critical_drift)
