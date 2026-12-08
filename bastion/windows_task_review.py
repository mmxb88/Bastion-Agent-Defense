"""Read-only scheduled-task definition review for the current Windows identity.

Task Scheduler may hide inaccessible tasks. A successful observation is not
proof of complete machine visibility or a clean baseline. Only hashes cross
the native collector boundary; only aggregate counts leave the monitor.
No task registration, execution, deletion or permission changes.
"""
from dataclasses import dataclass
from math import isfinite
from pathlib import Path
from threading import Lock
from time import perf_counter
import base64
import json
import os
import re
import subprocess
import sys

_MAX_TASKS=4096
_MAX_FOLDERS=1024
_MAX_OUTPUT=1024*1024

_SCRIPT=r"""
$ErrorActionPreference='Stop'
$ProgressPreference='SilentlyContinue'
$svc=New-Object -ComObject 'Schedule.Service'
$svc.Connect()
$todo=[System.Collections.Generic.Queue[object]]::new()
$todo.Enqueue($svc.GetFolder('\'))
$seen=[System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::OrdinalIgnoreCase)
$rows=[System.Collections.Generic.List[object]]::new()
$hash=[System.Security.Cryptography.SHA256]::Create()
try {
    while ($todo.Count -gt 0) {
        $folder=$todo.Dequeue()
        if (-not $seen.Add([string]$folder.Path) -or $seen.Count -gt 1024) { throw 'folder limit' }
        foreach ($child in $folder.GetFolders(0)) {
            if ($todo.Count+$seen.Count -ge 1024) { throw 'folder limit' }
            $todo.Enqueue($child)
        }
        foreach ($task in $folder.GetTasks(1)) {
            if ($rows.Count -ge 4096) { throw 'task limit' }
            $path=[string]$task.Path
            $xml=[string]$task.Xml
            if ($path.Length -eq 0 -or $path.Length -gt 4096 -or
                $xml.Length -eq 0 -or $xml.Length -gt 262144) { throw 'definition limit' }
            $id=[BitConverter]::ToString($hash.ComputeHash([Text.Encoding]::Unicode.GetBytes($path.ToUpperInvariant()))).Replace('-','').ToLowerInvariant()
            $digest=[BitConverter]::ToString($hash.ComputeHash([Text.Encoding]::Unicode.GetBytes($xml))).Replace('-','').ToLowerInvariant()
            $rows.Add(@{id=$id;digest=$digest})
        }
    }
    ConvertTo-Json -InputObject @($rows.ToArray()) -Compress -Depth 3
} finally {
    $hash.Dispose()
}
"""


@dataclass(frozen=True)
class TaskReview:
    status:str
    entries:int=0
    added:int=0
    removed:int=0
    modified:int=0


def _hex(value):
    return type(value) is str and re.fullmatch(r'[0-9a-f]{64}',value) is not None


def _decode(raw):
    if type(raw) is not bytes or not 1<=len(raw)<=_MAX_OUTPUT:
        raise ValueError('invalid task collector response size')
    def unique(pairs):
        result={}
        for key,value in pairs:
            if key in result:
                raise ValueError('duplicate collector field')
            result[key]=value
        return result
    rows=json.loads(raw.decode('ascii'),object_pairs_hook=unique)
    if type(rows) is not list or len(rows)>_MAX_TASKS:
        raise ValueError('invalid task collector response')
    result={}
    for row in rows:
        if (type(row) is not dict or set(row)!={'id','digest'}
                or not _hex(row['id']) or not _hex(row['digest']) or row['id'] in result):
            raise ValueError('invalid task digest')
        result[row['id']]=bytes.fromhex(row['digest'])
    return result


def _collect():
    if sys.platform!='win32' or os.name!='nt':
        raise RuntimeError('Windows required')
    powershell=Path(os.environ['SystemRoot'])/'System32'/'WindowsPowerShell'/'v1.0'/'powershell.exe'
    encoded=base64.b64encode(_SCRIPT.encode('utf-16-le')).decode('ascii')
    env=dict(os.environ,PSModulePath=str(powershell.parent/'Modules'))
    completed=subprocess.run([str(powershell),'-NoProfile','-NonInteractive','-EncodedCommand',encoded],
        env=env,stdin=subprocess.DEVNULL,capture_output=True,timeout=20)
    if completed.returncode!=0 or completed.stderr:
        raise RuntimeError('task observation unavailable')
    return _decode(completed.stdout)


class TaskMonitor:
    def __init__(self,*,source=_collect,clock=perf_counter,max_duration=25):
        if (not callable(source) or not callable(clock)
                or type(max_duration) not in (int,float) or not isfinite(max_duration)
                or not .01<=max_duration<=30):
            raise ValueError('invalid task monitor policy')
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
                return TaskReview('unavailable')
            try:
                start=self._clock()
                if (type(start) not in (int,float) or not isfinite(start) or start<0
                        or (self._last is not None and start<self._last)):
                    raise ValueError('invalid clock')
                rows=self._source()
                if (type(rows) is not dict or len(rows)>_MAX_TASKS
                        or any(not _hex(k) or type(v) is not bytes or len(v)!=32
                               for k,v in rows.items())):
                    raise ValueError('invalid task inventory')
                end=self._clock()
                if (type(end) not in (int,float) or not isfinite(end)
                        or not 0<=end-start<=self._duration):
                    raise ValueError('uncertain task snapshot timing')
                old=self._previous
                self._previous=dict(rows)
                self._last=end
                if old is None:
                    return TaskReview('baseline',len(rows))
                added=len(rows.keys()-old.keys())
                removed=len(old.keys()-rows.keys())
                modified=sum(rows[k]!=old[k] for k in rows.keys()&old.keys())
                return TaskReview('review' if added or removed or modified else 'observed',
                                  len(rows),added,removed,modified)
            except Exception:
                self._fault=True
                return TaskReview('unavailable')
