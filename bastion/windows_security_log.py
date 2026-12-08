"""Read-only local Security log snapshot; metadata only, no event payload export.

No remote target, credentials, arbitrary XPath, audit-policy modification or
log clearing. A successful empty snapshot is not proof of absence of attacks.
Snapshot is not a lossless subscription; no cursor or persistent storage.
"""
from dataclasses import dataclass
from datetime import datetime, timezone
import ctypes
import os
import re
import subprocess
import sys
from xml.etree import ElementTree

_NS='{http://schemas.microsoft.com/win/2004/08/events/event}'
_PROVIDER='Microsoft-Windows-Security-Auditing'
_IDS=frozenset({4624,4625})
_MAX_BYTES=2*1024*1024
_QUERY='*[System[Provider[@Name="Microsoft-Windows-Security-Auditing"] and (EventID=4624 or EventID=4625)]]'
_TIME=re.compile(r'[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}(?:\.[0-9]{1,7})?Z')


@dataclass(frozen=True)
class AuthenticationEvent:
    record_id: int
    event_id: int
    occurred_utc: str


@dataclass(frozen=True)
class SecuritySnapshot:
    status: str
    events: tuple[AuthenticationEvent,...]=()
    limit_reached: bool=False


def _single(parent,tag):
    nodes=parent.findall(_NS+tag)
    if len(nodes)!=1:
        raise ValueError('missing or ambiguous security metadata')
    return nodes[0]


def _parse(data,limit):
    if len(data)>_MAX_BYTES:
        raise ValueError('event snapshot too large')
    if not data:
        return ()
    # wevtutil /uni:true uses UTF-16; accept BOM or explicit little endian.
    xml=data.decode('utf-16' if data.startswith((b'\xff\xfe',b'\xfe\xff')) else 'utf-16-le')
    if not xml.strip():
        return ()
    if '<!' in xml:
        raise ValueError('unsupported XML declaration')
    root=ElementTree.fromstring(xml)
    if root.tag!='Events' or len(root)>limit:
        raise ValueError('invalid event envelope')
    events=[]
    seen=set()
    for event in root:
        if event.tag!=_NS+'Event':
            raise ValueError('unexpected event')
        system=_single(event,'System')
        provider=_single(system,'Provider').get('Name')
        channel=_single(system,'Channel').text
        event_id=int(_single(system,'EventID').text)
        record=int(_single(system,'EventRecordID').text)
        stamp=_single(system,'TimeCreated').get('SystemTime','')
        if (provider!=_PROVIDER or channel!='Security' or event_id not in _IDS
                or not 0<record<2**64 or record in seen or not _TIME.fullmatch(stamp)):
            raise ValueError('unexpected security metadata')
        datetime.fromisoformat(stamp.replace('Z','+00:00'))
        seen.add(record)
        events.append(AuthenticationEvent(record,event_id,stamp))
    return tuple(events)


def _system_tool():
    # Resolve the system directory using the OS, not PATH or a caller argument.
    kernel=ctypes.WinDLL('kernel32',use_last_error=True)
    get=kernel.GetSystemDirectoryW
    get.argtypes=[ctypes.POINTER(ctypes.c_wchar),ctypes.c_uint]
    get.restype=ctypes.c_uint
    buffer=ctypes.create_unicode_buffer(32768)
    length=get(buffer,len(buffer))
    if not 0<length<len(buffer):
        raise OSError('system directory unavailable')
    return os.path.join(buffer.value,'wevtutil.exe')


def read_authentication_snapshot(*,limit=32):
    """Newest local authentication metadata; explicit unavailable on errors.

    Count capped at 64, subprocess timeout 10 seconds, parse-size cap 2 MiB.
    Output capture itself is not a hard memory bound. Requires existing log
    access; never requests elevation. Raw event XML is not returned or logged.
    """
    if type(limit) is not int or not 1<=limit<=64:
        raise ValueError('invalid event limit')
    if sys.platform!='win32':
        return SecuritySnapshot('unavailable')
    try:
        result=subprocess.run([_system_tool(),'qe','Security','/q:'+_QUERY,
            '/rd:true','/f:xml','/e:Events','/uni:true','/c:'+str(limit)],
            stdin=subprocess.DEVNULL,stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,timeout=10,check=True)
        events=_parse(result.stdout,limit)
        return SecuritySnapshot('ok',events,len(events)==limit)
    except (OSError,ValueError,TypeError,OverflowError,ElementTree.ParseError,
            subprocess.SubprocessError):
        return SecuritySnapshot('unavailable')
