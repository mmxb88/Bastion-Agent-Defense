"""Read-only machine startup configuration snapshots.

Scope: HKLM Run and RunOnce, both registry views. No user hive access,
service/task enumeration, command execution, registry writes or remediation.
The first observation is a baseline, not a trusted clean configuration.
Only aggregate counts leave this monitor.
"""
from dataclasses import dataclass
from hashlib import sha256
from math import isfinite
from threading import Lock
from time import perf_counter
import sys

_MAX_VALUES=512
_MAX_CHARS=32768


@dataclass(frozen=True)
class PersistenceReview:
    status:str
    entries:int=0
    added:int=0
    removed:int=0
    modified:int=0


def _collect():
    if sys.platform!='win32':
        raise RuntimeError('Windows required')
    import winreg
    entries={}
    for view in (winreg.KEY_WOW64_32KEY,winreg.KEY_WOW64_64KEY):
        for kind in ('Run','RunOnce'):
            path=r'SOFTWARE\Microsoft\Windows\CurrentVersion'+'\\'+kind
            try:
                key=winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE,path,0,
                                    winreg.KEY_READ|view)
            except FileNotFoundError:
                continue
            with key:
                before=winreg.QueryInfoKey(key)
                if before[1]>_MAX_VALUES or len(entries)+before[1]>_MAX_VALUES:
                    raise ValueError('startup inventory exceeds policy')
                for i in range(before[1]):
                    name,value,typ=winreg.EnumValue(key,i)
                    if (type(name) is not str or len(name)>1024
                            or typ not in (winreg.REG_SZ,winreg.REG_EXPAND_SZ)
                            or type(value) is not str or len(value)>_MAX_CHARS):
                        raise ValueError('unsupported startup value')
                    ident=(view,kind,name.casefold())
                    if ident in entries:
                        raise ValueError('duplicate startup value')
                    entries[ident]=sha256((str(typ)+'\0'+value).encode('utf-16-le',errors='surrogatepass')).digest()
                if winreg.QueryInfoKey(key)!=before:
                    raise ValueError('startup registry changed during snapshot')
    return entries


class PersistenceMonitor:
    def __init__(self,*,source=_collect,clock=perf_counter,max_duration=2):
        if (not callable(source) or not callable(clock)
                or type(max_duration) not in (float,int) or not isfinite(max_duration)
                or not .01<=max_duration<=30):
            raise ValueError('invalid persistence monitor policy')
        self._source,self._clock,self._duration=source,clock,max_duration
        self._previous=None
        self._last=None
        self._fault=False
        self._lock=Lock()

    def snapshot(self):
        """Internal validated snapshot for a keyed reference; never a UI payload."""
        with self._lock:
            if self._fault or self._previous is None:
                raise RuntimeError('snapshot unavailable')
            return dict(self._previous)

    def poll(self):
        with self._lock:
            if self._fault:
                return PersistenceReview('unavailable')
            try:
                start=self._clock()
                if (type(start) not in (int,float) or not isfinite(start) or start<0
                        or (self._last is not None and start<self._last)):
                    raise ValueError('invalid observation clock')
                rows=self._source()
                if (type(rows) is not dict or len(rows)>_MAX_VALUES
                        or any(type(k) is not tuple or len(k)!=3
                            or type(k[0]) is not int or k[0] not in (256,512)
                            or k[1] not in ('Run','RunOnce')
                            or type(k[2]) is not str or len(k[2])>1024
                            or type(v) is not bytes or len(v)!=32
                            for k,v in rows.items())):
                    raise ValueError('invalid snapshot')
                end=self._clock()
                if (type(end) not in (float,int) or not isfinite(end)
                        or not 0<=end-start<=self._duration):
                    raise ValueError('snapshot timing uncertain')
                old=self._previous
                self._previous=dict(rows)
                self._last=end
                if old is None:
                    return PersistenceReview('baseline',len(rows))
                added=len(rows.keys()-old.keys())
                removed=len(old.keys()-rows.keys())
                modified=sum(rows[k]!=old[k] for k in rows.keys()&old.keys())
                return PersistenceReview('review' if added or removed or modified else 'observed',
                                         len(rows),added,removed,modified)
            except Exception:
                self._fault=True
                return PersistenceReview('unavailable')
