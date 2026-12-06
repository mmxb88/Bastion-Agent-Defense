"""Two-generation disk publication with an external compare-and-advance anchor."""
import hashlib
import os
import sqlite3
from contextlib import closing
from pathlib import Path
from threading import Lock
from time import time
from .audit import AuditError
from .checkpoint_store import _valid
from .containment import _identifier
from .horizon_snapshot import snapshot, restore
from .integrity import Checkpoint, MAX_BYTES, verify


class SnapshotStore:
    """Single trusted writer. Never recreate a missing store on reopen."""
    def __init__(self,path,key,*,instance,read_anchor,advance_anchor,initialize=False):
        if type(key) is not bytes or len(key)<32 or not _identifier(instance) or not callable(read_anchor) or not callable(advance_anchor) or type(initialize) is not bool:
            raise ValueError('invalid snapshot store configuration')
        self._path=Path(path).absolute()
        self._key,self._instance=key,instance
        self._read,self._advance=read_anchor,advance_anchor
        self._lock=Lock()
        self._fault=False
        if initialize:
            cp=self._anchor()
            if cp[0]!=0:
                raise AuditError('initialization requires unused anchor')
            fd=os.open(self._path,os.O_CREAT|os.O_EXCL|os.O_WRONLY,0o600)
            os.close(fd)
            with closing(self._connect()) as db,db:
                db.execute('CREATE TABLE snapshots (generation INTEGER PRIMARY KEY,data BLOB NOT NULL,tag BLOB NOT NULL)')
        with closing(self._connect()) as db:
            self._rows(db)

    def _connect(self):
        return sqlite3.connect(self._path.as_uri()+'?mode=rw',uri=True,timeout=2)

    def _anchor(self):
        cp=self._read()
        if not _valid(cp) or cp[0]>=2**53:
            raise AuditError('invalid snapshot anchor')
        return cp

    def _rows(self,db):
        rows=db.execute('SELECT generation,length(data),length(tag) FROM snapshots ORDER BY generation LIMIT 3').fetchall()
        if len(rows)>2 or any(type(n) is not int or not 1<=n<2**53 or type(size) is not int or not 0<size<=MAX_BYTES or length!=32 for n,size,length in rows):
            raise AuditError('invalid snapshot slots')
        return [row[0] for row in rows]

    def _load(self,db,cp):
        n,digest=cp
        row=db.execute('SELECT data,tag FROM snapshots WHERE generation=?',(n,)).fetchone()
        if row is None:
            raise AuditError('anchored snapshot missing')
        data,tag=row
        if type(data) is not bytes or len(data)>MAX_BYTES or type(tag) is not bytes:
            raise AuditError('invalid snapshot')
        checkpoint=Checkpoint(self._instance,'offline_snapshot',n,digest,tag)
        if not verify(data,checkpoint,self._key,instance=self._instance,purpose='offline_snapshot',expected_generation=n):
            raise AuditError('snapshot authentication failed')
        return data,checkpoint

    def publish(self,horizon,*,wall_clock=time):
        with self._lock:
            if self._fault:
                raise AuditError('snapshot publication recovery required')
            try:
                cp=self._anchor()
                n=cp[0]+1
                data,checkpoint=snapshot(horizon,self._key,instance=self._instance,generation=n,wall_clock=wall_clock)
                with closing(self._connect()) as db,db:
                    db.execute('BEGIN IMMEDIATE')
                    rows=self._rows(db)
                    if any(g>cp[0] for g in rows):
                        raise AuditError('unanchored pending snapshot')
                    if cp[0]:
                        self._load(db,cp)
                    db.execute('DELETE FROM snapshots WHERE generation<?',(cp[0],))
                    db.execute('INSERT INTO snapshots VALUES (?,?,?)',(n,data,checkpoint.tag))
                new=(n,hashlib.sha256(data).digest())
                if self._advance(cp,new) is not True or self._anchor()!=new:
                    raise AuditError('snapshot anchor advance uncertain')
                return new
            except Exception as exc:
                self._fault=True
                raise AuditError('snapshot publication failed') from exc

    def recover(self,horizon,*,wall_clock=time):
        """Restore only the anchored generation, not a newer pending slot."""
        with self._lock:
            cp=self._anchor()
            if cp[0]==0:
                raise AuditError('no committed snapshot')
            with closing(self._connect()) as db:
                db.execute('BEGIN')
                self._rows(db)
                data,checkpoint=self._load(db,cp)
                if self._anchor()!=cp:
                    raise AuditError('anchor changed during read')
            return restore(horizon,data,checkpoint,self._key,instance=self._instance,
                           expected_generation=cp[0],wall_clock=wall_clock)

    def prepare(self,horizon,*,allow_empty=False,wall_clock=time):
        """Validate startup state before exposing the service; single writer only."""
        if type(allow_empty) is not bool:
            raise ValueError('invalid bootstrap flag')
        with self._lock:
            if self._fault:
                raise AuditError('snapshot publication recovery required')
            cp=self._anchor()
            with closing(self._connect()) as db:
                db.execute('BEGIN')
                rows=self._rows(db)
                if any(n>cp[0] for n in rows):
                    raise AuditError('unanchored pending snapshot')
                if cp[0]==0:
                    if not allow_empty or rows or self._anchor()!=cp:
                        raise AuditError('explicit empty bootstrap required')
                    return 0
                data,checkpoint=self._load(db,cp)
                if self._anchor()!=cp:
                    raise AuditError('anchor changed during startup')
            return restore(horizon,data,checkpoint,self._key,instance=self._instance,
                           expected_generation=cp[0],wall_clock=wall_clock)
