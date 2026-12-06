"""Anchored retention of accepted contextual claims; trusted single writer."""
import hashlib
import hmac
import json
import os
import sqlite3
from contextlib import closing
from pathlib import Path
from threading import Lock
from .audit import AuditError, ZERO
from .checkpoint_store import CheckpointStore
from .context_review import ContextClaim

MAX_PAYLOAD=16384
TIERS=frozenset(('routine','review','urgent_review','visibility_degraded'))


class ContextJournal:
    """No reset or repair API. External trusted anchor required."""
    def __init__(self,path,key,anchor,*,capacity=1024,initialize=False):
        if (type(key) is not bytes or len(key)<32 or type(anchor) is not CheckpointStore
                or anchor._stream!='context-journal' or key==anchor._key
                or type(capacity) is not int or not 1<=capacity<=4096
                or type(initialize) is not bool):
            raise ValueError('invalid context journal configuration')
        self._path=Path(path).absolute()
        self._key,self._anchor,self._capacity=key,anchor,capacity
        self._lock=Lock()
        self._fault=False
        if initialize:
            if anchor.read()!=(0,ZERO):
                raise AuditError('unused anchor required')
            fd=os.open(self._path,os.O_CREAT|os.O_EXCL|os.O_WRONLY,0o600)
            os.close(fd)
            with closing(self._connect()) as db,db:
                db.execute('CREATE TABLE claims (seq INTEGER PRIMARY KEY, payload BLOB NOT NULL, tag BLOB NOT NULL)')
        if os.path.samefile(self._path,anchor._path):
            raise ValueError('separate anchor required')
        self.verify()

    def _connect(self):
        return sqlite3.connect(self._path.as_uri()+'?mode=rw',uri=True,timeout=2)

    def _tag(self,n,prev,payload):
        data=json.dumps(['bastion-context-journal-v1',self._anchor._instance,n,
                         prev.hex(),hashlib.sha256(payload).hexdigest()],
                        ensure_ascii=True,separators=(',',':')).encode('ascii')
        return hmac.digest(self._key,data,'sha256')

    def _scan(self,db,cp,*,collect=False):
        n=0
        prev=ZERO
        records=[]
        rows=db.execute('SELECT seq,CASE WHEN length(payload)<=? THEN payload END,'
                        'CASE WHEN length(tag)=32 THEN tag END FROM claims ORDER BY seq LIMIT ?',
                        (MAX_PAYLOAD,self._capacity+1))
        for seq,payload,tag in rows:
            n+=1
            if (n>self._capacity or seq!=n or type(payload) is not bytes
                    or not 0<len(payload)<=MAX_PAYLOAD or type(tag) is not bytes
                    or not hmac.compare_digest(self._tag(n,prev,payload),tag)):
                raise AuditError('invalid context evidence')
            prev=tag
            if collect:
                records.append(payload)
        if (n,prev)!=cp:
            raise AuditError('context checkpoint mismatch')
        return tuple(records)

    def _read(self,collect):
        with self._lock:
            if self._fault:
                raise AuditError('context journal recovery required')
            try:
                cp=self._anchor.read()
                with closing(self._connect()) as db:
                    db.execute('BEGIN')
                    records=self._scan(db,cp,collect=collect)
                    if self._anchor.read()!=cp:
                        raise AuditError('context anchor changed during read')
                return records if collect else cp
            except Exception as exc:
                self._fault=True
                raise AuditError('context journal unavailable') from exc

    def verify(self):
        return self._read(False)

    def records(self):
        """Authenticated historical records, not new claims or authorization."""
        return self._read(True)

    def record(self,claim,tag,tier):
        """Call only after ContextVerifier accepted this exact claim."""
        if (type(claim) is not ContextClaim or claim.audience!=self._anchor._instance
                or type(tag) is not bytes or len(tag)!=32
                or type(tier) is not str or tier not in TIERS):
            raise ValueError('invalid accepted context')
        payload=json.dumps(['bastion-context-record-v1',claim.payload().decode('ascii'),
                            tag.hex(),tier],ensure_ascii=True,separators=(',',':')).encode('ascii')
        if len(payload)>MAX_PAYLOAD:
            raise ValueError('context record too large')
        with self._lock:
            if self._fault:
                raise AuditError('context journal recovery required')
            try:
                cp=self._anchor.read()
                with closing(self._connect()) as db,db:
                    db.execute('BEGIN IMMEDIATE')
                    self._scan(db,cp)
                    if cp[0]>=self._capacity:
                        raise AuditError('context journal capacity')
                    n=cp[0]+1
                    new=(n,self._tag(n,cp[1],payload))
                    db.execute('INSERT INTO claims VALUES (?,?,?)',(n,payload,new[1]))
                if self._anchor.advance(cp,new) is not True or self._anchor.read()!=new:
                    raise AuditError('context anchor advance uncertain')
                return new
            except Exception as exc:
                self._fault=True
                raise AuditError('context evidence retention uncertain') from exc
