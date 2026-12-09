"""Read-only endpoint dashboard observation; never open audit/key directories.

SCM state and last published status are separate sources. The status is not
authenticated evidence, and its timestamp cannot prove a running service
produced it. Existing ACLs remain authoritative. Access denial is unavailable,
never an indication that the host is protected.
"""
import ctypes
from ctypes import wintypes
from dataclasses import dataclass
import json
import os
from pathlib import Path
import sys
from time import time,monotonic
from math import isfinite
from .windows_install_plan import SERVICE

_MAX=4096
_STATES={1:'stopped',2:'start_pending',3:'stop_pending',4:'running',
         5:'continue_pending',6:'pause_pending',7:'paused'}
_VIS=('starting','healthy','limited','degraded')
_PRI=('routine','undetermined','review','urgent_review')
_EVIDENCE=('verified','retained','unchanged','unavailable')
_LEGACY_SENSOR_KEYS=('process','selected_tcp','host_tcp','authentication','integrity','startup','services','tasks')
_SENSOR_KEYS=_LEGACY_SENSOR_KEYS+('protected_files',)
_SENSOR_STATES=('not_reported','baseline','observed','limited','review','urgent_review','cached','changed','matched','unavailable','starting')


@dataclass(frozen=True)
class ServiceState:
    state:str
    pid:int=0
    win32_exit:int=0
    specific_exit:int=0


@dataclass(frozen=True)
class Status:
    visibility:str
    priority:str='undetermined'
    triage:str='undetermined'
    evidence:str='unavailable'
    sequence:int=0
    observed:int|None=None
    history:tuple|None=None
    sensors:tuple|None=None


@dataclass(frozen=True)
class Observation:
    service:ServiceState
    status:Status|None
    freshness:str


def _native():
    if sys.platform!='win32' or os.name!='nt':
        raise RuntimeError('native Windows required')


def _unique(pairs):
    result={}
    for key,value in pairs:
        if key in result:
            raise ValueError('duplicate status field')
        result[key]=value
    return result


def decode(raw):
    if type(raw) is not bytes or not 1<=len(raw)<=_MAX:
        raise ValueError('invalid status length')
    data=json.loads(raw.decode('ascii'),object_pairs_hook=_unique)
    if type(data) is not dict or type(data.get('schema')) is not int or data['schema'] not in (1,2,3,4,5):
        raise ValueError('unsupported status schema')
    if data=={'schema':1,'visibility':'not_started'}:
        return Status('not_started')
    fields={'schema','visibility','priority','triage','evidence','evidence_sequence','observed_unix'}
    if data['schema'] in (2,3,4,5):
        fields.add('history')
    if data['schema'] in (3,4,5):
        fields.add('sensors')
    if (set(data)!=fields
            or data['visibility'] not in _VIS or data['priority'] not in _PRI
            or data['triage'] not in _PRI+('observe',)
            or data['evidence'] not in _EVIDENCE
            or type(data['evidence_sequence']) is not int
            or not 0<=data['evidence_sequence']<2**63
            or type(data['observed_unix']) is not int
            or not 0<=data['observed_unix']<2**53):
        raise ValueError('invalid status projection')
    history=None
    if data['schema'] in (2,4) or (data['schema'] in (3,5) and data['history'] is not None):
        from .endpoint_journal import RetainedAlert
        from .alert_categories import valid_mask
        row_fields={'visibility','priority','triage','sequence'}
        if data['schema'] in (4,5):
            row_fields.add('categories')
        rows=data['history']
        if type(rows) is not list or len(rows)>20 or data['evidence']=='unavailable':
            raise ValueError('invalid projected history')
        entries=[]
        for row in rows:
            if (type(row) is not dict or set(row)!=row_fields
                    or (data['schema'] in (4,5) and not valid_mask(row['categories']))
                    or row['visibility'] not in _VIS or row['priority'] not in _PRI
                    or row['triage'] not in _PRI+('observe',)
                    or (row['priority'] not in ('review','urgent_review') and row['visibility']!='degraded')
                    or type(row['sequence']) is not int or not 1<=row['sequence']<2**63
                    or (entries and row['sequence']!=entries[-1].sequence+1)):
                raise ValueError('invalid projected alert')
            entries.append(RetainedAlert(**row))
        if entries and entries[0].sequence!=max(1,entries[-1].sequence-19):
            raise ValueError('incomplete projected suffix')
        if data['evidence'] in ('retained','unchanged'):
            if (not entries or entries[-1].sequence!=data['evidence_sequence']
                    or (entries[-1].visibility,entries[-1].priority,entries[-1].triage)
                    !=(data['visibility'],data['priority'],data['triage'])):
                raise ValueError('current alert and projected history disagree')
        history=tuple(entries)
    sensors=None
    if data['schema'] in (3,5) or (data['schema']==4 and data['sensors'] is not None):
        keys=_SENSOR_KEYS if data['schema']==5 else _LEGACY_SENSOR_KEYS
        raw_sensors=data['sensors']
        if (type(raw_sensors) is not dict or set(raw_sensors)!=set(keys)
                or any(type(v) is not str or v not in _SENSOR_STATES for v in raw_sensors.values())):
            raise ValueError('invalid sensor projection')
        sensors=tuple((key,raw_sensors[key]) for key in keys)
    return Status(data['visibility'],data['priority'],data['triage'],data['evidence'],
                  data['evidence_sequence'],data['observed_unix'],history,sensors)


def _query(name):
    _native()
    api=ctypes.WinDLL('advapi32',use_last_error=True)
    op=api.OpenSCManagerW
    op.argtypes=[wintypes.LPCWSTR,wintypes.LPCWSTR,wintypes.DWORD]
    op.restype=wintypes.HANDLE
    service=api.OpenServiceW
    service.argtypes=[wintypes.HANDLE,wintypes.LPCWSTR,wintypes.DWORD]
    service.restype=wintypes.HANDLE
    close=api.CloseServiceHandle
    close.argtypes=[wintypes.HANDLE]
    close.restype=wintypes.BOOL
    query=api.QueryServiceStatusEx
    query.argtypes=[wintypes.HANDLE,wintypes.DWORD,ctypes.c_void_p,wintypes.DWORD,
                    ctypes.POINTER(wintypes.DWORD)]
    query.restype=wintypes.BOOL
    manager=op(None,None,1)  # SC_MANAGER_CONNECT only
    if not manager:
        return ServiceState('unavailable')
    try:
        handle=service(manager,name,4)  # SERVICE_QUERY_STATUS only
        if not handle:
            return ServiceState('not_installed' if ctypes.get_last_error()==1060 else 'unavailable')
        try:
            values=(wintypes.DWORD*9)()
            needed=wintypes.DWORD()
            if not query(handle,0,ctypes.byref(values),ctypes.sizeof(values),ctypes.byref(needed)):
                return ServiceState('unavailable')
            state=_STATES.get(values[1],'unavailable')
            return ServiceState(state,values[7],values[3],values[4])
        finally:
            close(handle)
    finally:
        close(manager)


def query_service():
    return _query(SERVICE)


def read_status(root):
    """Use a shared-delete read handle so publication is not blocked by the GUI."""
    _native()
    from .windows_acl import _shape
    root=Path(root)
    if not root.is_absolute() or root.resolve(strict=True)!=root:
        raise ValueError('absolute unaliased status root required')
    _shape(root,True)
    path=root/'status.json'
    api=ctypes.WinDLL('kernel32',use_last_error=True)
    create=api.CreateFileW
    create.argtypes=[wintypes.LPCWSTR,wintypes.DWORD,wintypes.DWORD,ctypes.c_void_p,
                     wintypes.DWORD,wintypes.DWORD,wintypes.HANDLE]
    create.restype=wintypes.HANDLE
    read=api.ReadFile
    read.argtypes=[wintypes.HANDLE,ctypes.c_void_p,wintypes.DWORD,
                   ctypes.POINTER(wintypes.DWORD),ctypes.c_void_p]
    read.restype=wintypes.BOOL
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
    handle=create(str(path),0x80000000,7,None,3,0x00200000,None)
    if handle==ctypes.c_void_p(-1).value or not handle:
        raise OSError('status access unavailable')
    try:
        info=Info()
        if (not inspect(handle,ctypes.byref(info))
                or info.attrs&(0x400|0x10) or info.links!=1 or info.high
                or not 1<=info.low<=_MAX):
            raise ValueError('unsupported status file')
        buf=ctypes.create_string_buffer(_MAX+1)
        count=wintypes.DWORD()
        if not read(handle,buf,len(buf),ctypes.byref(count),None) or count.value!=info.low:
            raise OSError('status read uncertain')
        return decode(buf.raw[:count.value])
    finally:
        close(handle)


def _valid_service(value):
    return (type(value) is ServiceState and type(value.state) is str
            and value.state in (*_STATES.values(),'unavailable','not_installed')
            and all(type(v) is int and 0<=v<2**32
                    for v in (value.pid,value.win32_exit,value.specific_exit))
            and (value.state!='running' or value.pid!=0))


def observe(root,*,query=query_service,reader=read_status,clock=time,elapsed_clock=monotonic):
    # Bound the complete observation, including the wall-clock sample.
    try:
        started=elapsed_clock()
        if type(started) not in (int,float) or not isfinite(started) or started<0:
            raise ValueError('invalid elapsed clock')
    except Exception:
        return Observation(ServiceState('unavailable'),None,'uncertain')
    try:
        before=query()
    except Exception:
        before=ServiceState('unavailable')
    try:
        report=reader(root)
    except Exception:
        report=None
    if type(report) is not Status:
        report=None
    try:
        after=query()
    except Exception:
        after=ServiceState('unavailable')
    now=None
    if report is not None and report.observed is not None:
        try:
            now=clock()
        except Exception:
            pass
    try:
        ended=elapsed_clock()
        if (type(ended) not in (int,float) or not isfinite(ended)
                or ended<started or ended-started>=5):
            raise ValueError('observation deadline or elapsed clock uncertain')
    except Exception:
        return Observation(ServiceState('unavailable'),None,'uncertain')
    if not _valid_service(before) or not _valid_service(after):
        return Observation(ServiceState('unavailable'),report,'uncertain')
    if before!=after:
        return Observation(ServiceState('changing'),report,'uncertain')
    if after.state=='unavailable' or (after.state=='running' and
            (after.win32_exit!=0 or after.specific_exit!=0)):
        return Observation(ServiceState('unavailable'),report,'uncertain')
    if report is None:
        return Observation(after,None,'unavailable')
    if report.observed is None:
        return Observation(after,report,'not_observed')
    try:
        if (type(now) not in (int,float) or not isfinite(now) or now<0
                or type(report.observed) is not int or not 0<=report.observed<2**53):
            raise ValueError('invalid observation clock')
        age=now-report.observed
        if not 0<=age<=20:
            freshness='stale_or_clock_uncertain'
        elif after.state!='running':
            freshness='historical'
        else:
            freshness='recent_unverified'
    except Exception:
        freshness='uncertain'
    return Observation(after,report,freshness)
