"""Local status projection, not authenticated evidence.

A trusted private parent and the exclusive endpoint service owner are required.
No raw sensor content, credentials, or identity metadata is published. A
crashed replacement leaves a temporary file; refuse reopening until reviewed.
Status is a last observation, never proof that the service is still alive.
"""
import json
import os
from pathlib import Path
from time import time
from .endpoint_review import EndpointReport

_FILE='status.json'
_PENDING='status.pending'
_VIS=('starting','healthy','limited','degraded')
_PRI=('routine','undetermined','review','urgent_review')
_EVIDENCE=('verified','retained','unchanged','unavailable')


def _encode(report):
    if (type(report) is not EndpointReport or report.visibility not in _VIS
            or report.priority not in _PRI or report.triage not in _PRI+('observe',)
            or report.evidence not in _EVIDENCE
            or type(report.evidence_sequence) is not int
            or not 0<=report.evidence_sequence<2**63):
        raise ValueError('invalid status projection')
    return (json.dumps(dict(schema=1,visibility=report.visibility,
        priority=report.priority,triage=report.triage,evidence=report.evidence,
        evidence_sequence=report.evidence_sequence,observed_unix=int(time())),
        sort_keys=True,separators=(',',':'))+'\n').encode('ascii')


def provision(root,*,reader=None):
    from .windows_storage import create_root
    from .windows_evidence import _write
    root=Path(root)
    if (not root.is_absolute() or root.parent.resolve(strict=True)!=root.parent
            or root.exists() or root.is_symlink()):
        raise ValueError('new private status root required')
    if reader is not None:
        from .windows_status_access import validate
        from .windows_storage import current_sid
        validate(reader,current_sid())
    create_root(root)
    _write(root,_FILE,b'{"schema":1,"visibility":"not_started"}\n')
    if reader is not None:
        from .windows_status_access import grant_new
        grant_new(root,reader)


class StatusSink:
    def __init__(self,root,*,reader=None):
        from .windows_storage import check_root
        from .windows_evidence import _private
        root=Path(root)
        if not root.is_absolute() or root.resolve(strict=True)!=root:
            raise ValueError('existing unaliased status root required')
        if reader is None:
            check_root(root)
            if {p.name for p in root.iterdir()}!={_FILE}:
                raise ValueError('unexpected status inventory')
            _private(root,root/_FILE)
        else:
            from .windows_status_access import check
            check(root,reader)
        self._reader=reader
        self._root=root
        self._fault=False

    def __call__(self,report):
        from .windows_acl import _shape
        if self._fault:
            return False
        try:
            data=_encode(report)
            if self._reader is not None:
                from .windows_status_access import check
                check(self._root,self._reader)
            if {p.name for p in self._root.iterdir()}!={_FILE}:
                raise ValueError('unexpected status inventory')
            _shape(self._root,True)
            _shape(self._root/_FILE,False)
            pending=self._root/_PENDING
            with pending.open('xb') as f:
                f.write(data)
                f.flush()
                os.fsync(f.fileno())
            _shape(pending,False)
            if self._reader is not None:
                check(self._root,self._reader,pending=True)
            os.replace(pending,self._root/_FILE)
            return True
        except Exception:
            self._fault=True
            return False
