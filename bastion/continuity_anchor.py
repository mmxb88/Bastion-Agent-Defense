"""Optional anchored continuity journal; trusted local provisioning only.

Authenticates journal bytes, not the truth of the observed service state.
A crash between file flush and anchor advance leaves unverifiable evidence.
Dedicated fresh audit and independent checkpoint storage are required.
"""
import hashlib
import json
from threading import Lock
from .audit import Audit,ZERO

MAX_SAMPLES=720
_MAX_ROWS=MAX_SAMPLES+2
_MAX_LINE=1024


class ContinuityAnchor:
    def __init__(self,audit,read_checkpoint,advance_checkpoint):
        if type(audit) is not Audit or not all(callable(x) for x in (read_checkpoint,advance_checkpoint)):
            raise ValueError('invalid continuity anchor')
        self._audit,self._read,self._advance=audit,read_checkpoint,advance_checkpoint
        self._lock=Lock()
        self._hash=hashlib.sha256()
        self._count=0
        self._fault=False
        if self._read()!=(0,ZERO) or self._audit.verify((0,ZERO))!=(0,ZERO):
            raise ValueError('fresh dedicated audit required')

    def record(self,line):
        with self._lock:
            if self._fault:
                raise RuntimeError('continuity anchor unavailable')
            try:
                if (type(line) is not bytes or not 1<=len(line)<=_MAX_LINE
                        or not line.endswith(b'\n') or line.count(b'\n')!=1
                        or self._count>=_MAX_ROWS):
                    raise ValueError('invalid continuity record')
                cp=self._read()
                if cp[0]!=self._count or self._audit.verify(cp)!=cp:
                    raise RuntimeError('continuity checkpoint uncertain')
                self._hash.update(line)
                new=self._audit.append(operation='continuity',asset='observer',
                    actor='session',outcome='sha256:'+self._hash.hexdigest(),checkpoint=cp)
                if self._advance(cp,new) is not True or self._read()!=new:
                    raise RuntimeError('continuity checkpoint advance failed')
                self._count+=1
            except Exception:
                self._fault=True
                raise


def verify_journal(path,audit,read_checkpoint):
    """Verify a bounded journal against its exact anchor; no silent recovery."""
    if type(audit) is not Audit or not callable(read_checkpoint):
        raise ValueError('invalid verifier')
    cp=read_checkpoint()
    if not 1<=cp[0]<=_MAX_ROWS:
        raise ValueError('empty or invalid anchor')
    payload=audit.last_payload(cp)
    digest=hashlib.sha256()
    last=None
    count=0
    with open(path,'rb') as stream:
        while True:
            line=stream.readline(_MAX_LINE+1)
            if not line:
                break
            count+=1
            if count>_MAX_ROWS or len(line)>_MAX_LINE or not line.endswith(b'\n'):
                raise ValueError('invalid journal length')
            digest.update(line)
            last=json.loads(line)
            if type(last) is not dict or (count==1 and last.get('kind')!='session_start'):
                raise ValueError('invalid journal record')
    expected=['continuity','observer','session','sha256:'+digest.hexdigest()]
    if count!=cp[0] or json.loads(payload)!=expected or read_checkpoint()!=cp:
        raise ValueError('journal does not match independent checkpoint')
    return 'complete' if last.get('kind')=='session_end' else 'incomplete'
