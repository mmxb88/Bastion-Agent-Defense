"""Read-only triage of offline, quiescent incident stores; never repair."""
import hmac
import json
import os
import sqlite3
from contextlib import closing
from dataclasses import dataclass
from pathlib import Path
from .audit import ZERO, AuditError
from .checkpoint_store import _valid
from .containment import _identifier


@dataclass(frozen=True)
class RecoveryReport:
    status: str
    journal: int | None = None
    primary: int | None = None
    witness: int | None = None


def _connect(path):
    return sqlite3.connect(Path(path).absolute().as_uri()+'?mode=ro',
                           uri=True, timeout=2)


def _anchor(path, key, instance, stream):
    with closing(_connect(path)) as db:
        db.execute('PRAGMA query_only=ON')
        rows=db.execute('SELECT id,seq,digest,mac FROM anchor LIMIT 2').fetchall()
    if len(rows)!=1:
        raise AuditError('invalid anchor rows')
    ident,n,digest,mac=rows[0]
    cp=(n,digest)
    if ident!=1 or not _valid(cp) or type(mac) is not bytes:
        raise AuditError('invalid anchor')
    payload=json.dumps(['bastion-anchor-v1',instance,stream,n,digest.hex()],
                       ensure_ascii=True,separators=(',',':')).encode('ascii')
    if not hmac.compare_digest(mac,hmac.digest(key,payload,'sha256')):
        raise AuditError('anchor authentication failed')
    return cp


def _journal(path,key,stream,capacity,anchors):
    wanted={cp[0] for cp in anchors}
    found={0:ZERO}
    count,prev=0,ZERO
    with closing(_connect(path)) as db:
        db.execute('PRAGMA query_only=ON')
        db.execute('BEGIN')
        for seq,payload,tag in db.execute('SELECT seq,payload,tag FROM audit ORDER BY seq LIMIT ?', (capacity+1,)):
            count+=1
            if count>capacity or seq!=count or type(payload) is not str or len(payload)>4096 or type(tag) is not bytes or len(tag)!=32:
                raise AuditError('invalid journal chain')
            data=json.dumps(['bastion-audit-v1',stream,seq,prev.hex(),payload],
                            ensure_ascii=True,separators=(',',':')).encode('ascii')
            if not hmac.compare_digest(tag,hmac.digest(key,data,'sha256')):
                raise AuditError('journal authentication failed')
            prev=tag
            if seq in wanted:
                found[seq]=tag
    return (count,prev),all(found.get(n)==digest for n,digest in anchors)


def diagnose(journal_path,primary_path,witness_path,*,journal_key,primary_key,
             witness_key,instance,stream,capacity=10000):
    """Only use with writers stopped or consistent offline copies."""
    keys=(journal_key,primary_key,witness_key)
    if not all(type(k) is bytes and len(k)>=32 for k in keys) or len(set(keys))!=3:
        raise ValueError('three distinct keys required')
    if not _identifier(instance) or not _identifier(stream) or type(capacity) is not int or not 1<=capacity<=100000:
        raise ValueError('invalid diagnostic configuration')
    try:
        paths=[Path(p).absolute() for p in (journal_path,primary_path,witness_path)]
        if any(os.path.samefile(paths[i],paths[j]) for i,j in ((0,1),(0,2),(1,2))):
            return RecoveryReport('invalid_storage_layout')
        primary=_anchor(paths[1],primary_key,instance,stream)
        witness=_anchor(paths[2],witness_key,instance,stream)
        tail,matched=_journal(paths[0],journal_key,stream,capacity,(primary,witness))
    except (OSError,sqlite3.Error,AuditError,ValueError):
        return RecoveryReport('unavailable_or_invalid')
    n,p,w=tail[0],primary[0],witness[0]
    if not matched:
        status='anchor_not_in_chain'
    elif tail==primary==witness:
        status='consistent'
    elif primary==witness and n==p+1:
        status='possible_unanchored_append'
    elif n==w==p+1 and tail==witness:
        status='possible_partial_checkpoint'
    else:
        status='unexpected_divergence'
    return RecoveryReport(status,n,p,w)
