"""Observe selected machine service registry configuration, not SCM runtime state.

No service operation, command execution, registry mutation or remediation.
First snapshot is an untrusted baseline. Registry snapshots are not atomic
and do not cover all persistence mechanisms. Only aggregate counts are exposed.
"""
from dataclasses import dataclass
from hashlib import sha256
from math import isfinite
from threading import Lock
from time import perf_counter
import json
import sys

_MAX_SERVICES=4096
_FIELDS=('Start','Type','ImagePath','ObjectName','DelayedAutoStart')


@dataclass(frozen=True)
class ServiceReview:
    status:str
    entries:int=0
    added:int=0
    removed:int=0
    modified:int=0


def _planned_values(values,plan):
    """Project only the authorized provision-to-run transition, never hide drift."""
    from .windows_install_plan import InstallPlan
    if type(plan) is not InstallPlan or len(values)!=len(_FIELDS):
        raise ValueError('invalid installed transition')
    start,typ,image,account,delayed=values
    if (start!=(4,3) or typ!=(4,16) or image is None or image[0] not in (1,2)
            or image[1]!=plan.image('provision') or account is None
            or account[0] not in (1,2) or account[1].casefold()!=('NT SERVICE\\'+plan.name).casefold()
            or delayed not in (None,(4,0))):
        raise ValueError('unexpected provisioning configuration')
    return [(4,2 if plan.auto_start else 3),typ,(image[0],plan.image('run')),account,delayed]


def _collect(*,plan=None):
    if sys.platform!='win32':
        raise RuntimeError('Windows required')
    import winreg
    result={}
    with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE,
                        r'SYSTEM\CurrentControlSet\Services',0,winreg.KEY_READ) as root:
        before=winreg.QueryInfoKey(root)
        if before[0]>_MAX_SERVICES:
            raise ValueError('service inventory exceeds policy')
        for i in range(before[0]):
            name=winreg.EnumKey(root,i)
            if type(name) is not str or not 1<=len(name)<=256:
                raise ValueError('invalid service name')
            ident=name.casefold()
            if ident in result:
                raise ValueError('duplicate service name')
            values=[]
            with winreg.OpenKey(root,name,0,winreg.KEY_READ) as service:
                info=winreg.QueryInfoKey(service)
                for field in _FIELDS:
                    try:
                        value,kind=winreg.QueryValueEx(service,field)
                    except FileNotFoundError:
                        values.append(None)
                        continue
                    if field in ('Start','Type','DelayedAutoStart'):
                        if kind!=winreg.REG_DWORD or type(value) is not int or not 0<=value<2**32:
                            raise ValueError('invalid numeric configuration')
                    elif (kind not in (winreg.REG_SZ,winreg.REG_EXPAND_SZ)
                          or type(value) is not str or len(value)>32768):
                        raise ValueError('invalid string configuration')
                    values.append((kind,value))
                if winreg.QueryInfoKey(service)!=info:
                    raise ValueError('service configuration changed during read')
            if plan is not None and ident==plan.name.casefold():
                values=_planned_values(values,plan)
            result[ident]=sha256(json.dumps(values,ensure_ascii=True,
                                            separators=(',',':')).encode('ascii')).digest()
        if winreg.QueryInfoKey(root)!=before:
            raise ValueError('service inventory changed during read')
    if plan is not None and plan.name.casefold() not in result:
        raise ValueError('installed service not observed')
    return result


class ServiceMonitor:
    def __init__(self,*,source=_collect,clock=perf_counter,max_duration=5):
        if (not callable(source) or not callable(clock)
                or type(max_duration) not in (int,float) or not isfinite(max_duration)
                or not .01<=max_duration<=30):
            raise ValueError('invalid service monitor policy')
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
                return ServiceReview('unavailable')
            try:
                start=self._clock()
                if (type(start) not in (int,float) or not isfinite(start) or start<0
                        or (self._last is not None and start<self._last)):
                    raise ValueError('invalid clock')
                rows=self._source()
                if (type(rows) is not dict or len(rows)>_MAX_SERVICES
                        or any(type(k) is not str or not 1<=len(k)<=256
                            or k!=k.casefold() or type(v) is not bytes or len(v)!=32
                            for k,v in rows.items())):
                    raise ValueError('invalid service snapshot')
                end=self._clock()
                if (type(end) not in (int,float) or not isfinite(end)
                        or not 0<=end-start<=self._duration):
                    raise ValueError('uncertain snapshot timing')
                old=self._previous
                self._previous=dict(rows)
                self._last=end
                if old is None:
                    return ServiceReview('baseline',len(rows))
                added=len(rows.keys()-old.keys())
                removed=len(old.keys()-rows.keys())
                modified=sum(rows[k]!=old[k] for k in rows.keys()&old.keys())
                return ServiceReview('review' if added or removed or modified else 'observed',
                                     len(rows),added,removed,modified)
            except Exception:
                self._fault=True
                return ServiceReview('unavailable')
