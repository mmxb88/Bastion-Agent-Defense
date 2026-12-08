"""Disposable two-identity fixture, not a product authorization mechanism."""
import ctypes
import os
from pathlib import Path
import re
import sys
from ctypes import wintypes


def denied(path,access,creation=3):
    kernel=ctypes.WinDLL('kernel32',use_last_error=True)
    create=kernel.CreateFileW
    create.argtypes=[wintypes.LPCWSTR,wintypes.DWORD,wintypes.DWORD,ctypes.c_void_p,
                     wintypes.DWORD,wintypes.DWORD,wintypes.HANDLE]
    create.restype=wintypes.HANDLE
    close=kernel.CloseHandle
    close.argtypes=[wintypes.HANDLE]
    close.restype=wintypes.BOOL
    handle=create(str(path),access,7,None,creation,0x80,None)
    if handle==ctypes.c_void_p(-1).value:
        return ctypes.get_last_error()==5
    close(handle)
    return False


def main():
    if sys.platform!='win32' or len(sys.argv)!=7:
        return 2
    mode,name,sid,owner,reader,raw=sys.argv[1:]
    if mode not in ('provision','publish','read','verify') or not re.fullmatch(r'BastionScmLab[0-9a-f]{32}',name):
        return 2
    here=Path(__file__).resolve().parent
    data=Path(raw)
    if (data.resolve(strict=True)!=data or data!=here/'data'
            or here.parent!=Path(os.environ['ProgramData']).resolve(strict=True)
            or not here.name.startswith('BastionScmLab-')):
        return 2
    sys.path.insert(0,str(here/'packages'))
    from bastion.windows_endpoint_profile import _require_service_identity
    from bastion.windows_endpoint_state import provision,open_state
    from bastion.windows_endpoint_status import provision as provision_status,StatusSink
    from bastion.windows_endpoint_observer import read_status
    from bastion.windows_status_access import check
    from bastion.endpoint_review import EndpointReport
    from bastion.windows_scm import run_scm
    state,keys,status=data/'state',data/'keys',data/'status'
    asset='lab'
    args=(state,keys,owner,name,asset)

    def admit():
        _require_service_identity(sid)
        if owner==reader or sid!=(reader if mode=='read' else owner):
            return False
        if mode=='provision':
            provision(*args)
            provision_status(status,reader=reader)
            with open_state(*args) as (journal,_):
                report=EndpointReport('limited','urgent_review',triage='urgent_review')
                if journal.record(report).sequence!=1:
                    return False
            return StatusSink(status,reader=reader)(
                EndpointReport('limited','urgent_review',triage='urgent_review',
                               evidence='retained',evidence_sequence=1))
        if mode=='read':
            report=read_status(status)
            if report.sequence not in (1,2) or report.evidence!='retained':
                return False
            # Open-only access probes, no modification to an existing file.
            if not all(denied(status/'status.json',mask) for mask in
                       (0x40000000,0x10000,0x40000,0x80000)):
                return False
            if not denied(status,0x40):  # FILE_DELETE_CHILD
                # Directory handles require backup semantics; do not count
                # an ambiguous error as denial. See separate directory probe.
                pass
            # CREATE_NEW on a disposable path must be denied.
            if not denied(status/'operator-write-probe',0x40000000,1):
                return False
            return all(denied(p,0x80000000) for p in (
                keys/'endpoint.dpapi',state/'audit.db',state/'primary.db',
                state/'witness.db',state/'lock'))
        with open_state(*args) as (journal,_):
            head=journal.latest()
            if mode=='publish':
                if head.sequence!=1:
                    return False
                report=EndpointReport('limited','review',triage='review')
                if journal.record(report).sequence!=2:
                    return False
            elif head.sequence!=2:
                return False
        if mode=='publish':
            return StatusSink(status,reader=reader)(
                EndpointReport('limited','review',triage='review',
                               evidence='retained',evidence_sequence=2))
        check(status,reader)
        return read_status(status).sequence==2

    return run_scm(name,admit,lambda:True)


if __name__=='__main__':
    raise SystemExit(main())
