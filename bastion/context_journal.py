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
from .witness import WitnessedCheckpoint
from .context_review import ContextClaim
from .correlation import Correlator
from .context_cipher import ContextCipher, OVERHEAD

MAX_PAYLOAD=16384
TIERS=frozenset(('routine','review','urgent_review','visibility_degraded'))


class DuplicateContextClaim(AuditError):
    """Issuer and claim ID already committed to this journal."""


class ContextJournal:
    """No reset or repair API. External trusted anchor required."""
    def __init__(self,path,key,anchor,*,capacity=1024,initialize=False,encryption_key=None,rotation_keys=None,witness=None):
        if (type(key) is not bytes or len(key)<32 or type(anchor) is not CheckpointStore
                or anchor._stream not in ('context-journal','context-journal-encrypted','context-journal-rotating','context-journal-witnessed-rotating') or key==anchor._key
                or type(capacity) is not int or not 1<=capacity<=4096
                or type(initialize) is not bool):
            raise ValueError('invalid context journal configuration')
        witnessed=anchor._stream=='context-journal-witnessed-rotating'
        if witnessed:
            if type(witness) is not CheckpointStore or witness._key==key:
                raise ValueError('dedicated witness required')
            checkpoint=WitnessedCheckpoint(anchor,witness)
        elif witness is not None:
            raise ValueError('witnessed stream required')
        else:
            checkpoint=anchor
        rotating=witnessed or anchor._stream=='context-journal-rotating'
        encrypted=rotating or anchor._stream=='context-journal-encrypted'
        if rotating:
            if (encryption_key is not None or type(rotation_keys) is not tuple or not 1<=len(rotation_keys)<=8
                    or not all(type(k) is bytes and len(k)==32 and k not in (key,anchor._key) for k in rotation_keys)
                    or len(set(rotation_keys))!=len(rotation_keys)):
                raise ValueError('invalid rotation keyring')
            if witnessed and witness._key in rotation_keys:
                raise ValueError('witness key must be distinct')
            encryption_key=rotation_keys[0]
        elif rotation_keys is not None:
            raise ValueError('rotating anchor required')
        if encrypted:
            if type(encryption_key) is not bytes or len(encryption_key)!=32 or encryption_key in (key,anchor._key):
                raise ValueError('dedicated encryption key required')
        elif encryption_key is not None:
            raise ValueError('encrypted anchor required')
        self._path=Path(path).absolute()
        self._key,self._anchor,self._capacity=key,anchor,capacity
        self._checkpoint,self._witness=checkpoint,witness
        self._rotation_keys=rotation_keys
        self._encryption_key=encryption_key
        self._cipher=ContextCipher(encryption_key,instance=anchor._instance) if encrypted else None
        self._ciphers=tuple(ContextCipher(k,instance=anchor._instance) for k in rotation_keys) if rotating else ()
        self._table='witnessed_claims' if witnessed else 'rotating_claims' if rotating else 'encrypted_claims' if encrypted else 'claims'
        self._limit=MAX_PAYLOAD+OVERHEAD if encrypted else MAX_PAYLOAD
        self._lock=Lock()
        self._fault=False
        self._nonce_cache={}
        if initialize:
            if checkpoint.read()!=(0,ZERO):
                raise AuditError('unused anchor required')
            fd=os.open(self._path,os.O_CREAT|os.O_EXCL|os.O_WRONLY,0o600)
            os.close(fd)
            with closing(self._connect()) as db,db:
                db.execute('CREATE TABLE '+self._table+' (seq INTEGER PRIMARY KEY, payload BLOB NOT NULL, tag BLOB NOT NULL)')
                if encrypted:
                    db.execute('CREATE TABLE crypto_meta (id INTEGER PRIMARY KEY CHECK(id=1), tag BLOB NOT NULL)')
                    db.execute('INSERT INTO crypto_meta VALUES (1,?)',(self._keycheck(),))
        if os.path.samefile(self._path,anchor._path) or (witnessed and os.path.samefile(self._path,witness._path)):
            raise ValueError('separate anchor required')
        self.verify()

    def _connect(self):
        return sqlite3.connect(self._path.as_uri()+'?mode=rw',uri=True,timeout=2)

    def _keycheck(self):
        context=json.dumps(['bastion-context-keycheck-v1',self._anchor._instance],
                           ensure_ascii=True,separators=(',',':')).encode('ascii')
        return hmac.digest(self._key,hmac.digest(self._encryption_key,context,'sha256'),'sha256')

    def _format(self,db):
        names={r[0] for r in db.execute("SELECT name FROM sqlite_master WHERE type='table' LIMIT 4")}
        expected={self._table,'crypto_meta'} if self._cipher is not None else {'claims'}
        if names!=expected:
            raise AuditError('context journal format mismatch')
        if self._cipher is not None:
            rows=db.execute('SELECT id,CASE WHEN length(tag)=32 THEN tag END FROM crypto_meta LIMIT 2').fetchall()
            if (len(rows)!=1 or rows[0][0]!=1 or type(rows[0][1]) is not bytes
                    or not hmac.compare_digest(rows[0][1],self._keycheck())):
                raise AuditError('context encryption key mismatch')

    def _tag(self,n,prev,payload):
        domain='bastion-context-journal-witnessed-v1' if self._witness is not None else 'bastion-context-journal-rotating-v1' if self._rotation_keys is not None else 'bastion-context-journal-encrypted-v1' if self._cipher is not None else 'bastion-context-journal-v1'
        data=json.dumps([domain,self._anchor._instance,n,
                         prev.hex(),hashlib.sha256(payload).hexdigest()],
                        ensure_ascii=True,separators=(',',':')).encode('ascii')
        return hmac.digest(self._key,data,'sha256')

    def _nonce(self,payload):
        try:
            record=json.loads(payload)
            if (type(record) is not list or len(record)!=4
                    or record[0]!='bastion-context-record-v1' or type(record[1]) is not str):
                raise ValueError('invalid record')
            claim=json.loads(record[1])
            if (type(claim) is not list or len(claim)!=11
                    or claim[0]!='bastion-context-v1' or claim[2]!=self._anchor._instance
                    or not all(Correlator._valid(claim[i]) for i in (1,7))):
                raise ValueError('invalid claim')
            return claim[1],claim[7]
        except (ValueError,TypeError,RecursionError) as exc:
            raise AuditError('invalid retained claim identity') from exc

    def _rotation_marker(self,epoch,seq,previous):
        context=json.dumps(['bastion-context-rotation-key-v1',self._anchor._instance,epoch,seq,previous.hex()],
                           ensure_ascii=True,separators=(',',':')).encode('ascii')
        proof=hmac.digest(self._rotation_keys[epoch],context,'sha256').hex()
        return json.dumps(['bastion-context-rotation-v1',epoch,proof],
                          ensure_ascii=True,separators=(',',':')).encode('ascii')

    def _scan(self,db,cp,*,collect=False,reject_nonce=None):
        self._format(db)
        n=0
        prev=ZERO
        records=[]
        next_cache={}
        duplicate=False
        epoch=0
        rows=db.execute('SELECT seq,CASE WHEN length(payload)<=? THEN payload END,'
                        'CASE WHEN length(tag)=32 THEN tag END FROM '+self._table+' ORDER BY seq LIMIT ?',
                        (self._limit,self._capacity+1))
        for seq,payload,tag in rows:
            n+=1
            if (n>self._capacity or seq!=n or type(payload) is not bytes
                    or not 0<len(payload)<=self._limit or type(tag) is not bytes
                    or not hmac.compare_digest(self._tag(n,prev,payload),tag)):
                raise AuditError('invalid context evidence')
            cipher=self._ciphers[epoch] if self._rotation_keys is not None else self._cipher
            decoded=cipher.decrypt(payload,seq=n,previous=prev) if cipher is not None else payload
            if self._rotation_keys is not None and decoded.startswith(b'["bastion-context-rotation-v1",'):
                if epoch+1>=len(self._rotation_keys) or not hmac.compare_digest(decoded,self._rotation_marker(epoch+1,n,prev)):
                    raise AuditError('missing or invalid rotation key')
                epoch+=1
            else:
                # The row was read again, its chain tag recomputed, and its AEAD
                # verified above. Cache only identity parsing, never authentication.
                cached=self._nonce_cache.get(n)
                nonce=cached[1] if cached is not None and hmac.compare_digest(cached[0],tag) else self._nonce(decoded)
                next_cache[n]=(tag,nonce)
                if reject_nonce is not None and nonce==reject_nonce:
                    duplicate=True
                if collect:
                    records.append(decoded)
            prev=tag
        if (n,prev)!=cp:
            raise AuditError('context checkpoint mismatch')
        self._nonce_cache=next_cache
        if duplicate:
            raise DuplicateContextClaim('claim identity already retained')
        return tuple(records),epoch

    def _read(self,collect):
        with self._lock:
            if self._fault:
                raise AuditError('context journal recovery required')
            try:
                cp=self._checkpoint.read()
                with closing(self._connect()) as db:
                    db.execute('BEGIN')
                    records,_=self._scan(db,cp,collect=collect)
                    if self._checkpoint.read()!=cp:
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
                cp=self._checkpoint.read()
                with closing(self._connect()) as db,db:
                    db.execute('BEGIN IMMEDIATE')
                    _,epoch=self._scan(db,cp,reject_nonce=(claim.issuer,claim.claim_id))
                    if cp[0]>=self._capacity:
                        raise AuditError('context journal capacity')
                    n=cp[0]+1
                    cipher=self._ciphers[epoch] if self._rotation_keys is not None else self._cipher
                    stored=cipher.encrypt(payload,seq=n,previous=cp[1]) if cipher is not None else payload
                    new=(n,self._tag(n,cp[1],stored))
                    db.execute('INSERT INTO '+self._table+' VALUES (?,?,?)',(n,stored,new[1]))
                if self._checkpoint.advance(cp,new) is not True or self._checkpoint.read()!=new:
                    raise AuditError('context anchor advance uncertain')
                return new
            except DuplicateContextClaim:
                raise
            except Exception as exc:
                self._fault=True
                raise AuditError('context evidence retention uncertain') from exc

    def rotate(self):
        """Activate the next pre-provisioned key by appending an anchored marker."""
        if self._rotation_keys is None:
            raise ValueError('rotating journal required')
        with self._lock:
            if self._fault:
                raise AuditError('context journal recovery required')
            try:
                cp=self._checkpoint.read()
                with closing(self._connect()) as db,db:
                    db.execute('BEGIN IMMEDIATE')
                    _,epoch=self._scan(db,cp)
                    if epoch+1>=len(self._rotation_keys):
                        return False
                    if cp[0]>=self._capacity:
                        raise AuditError('context journal capacity')
                    n=cp[0]+1
                    marker=self._rotation_marker(epoch+1,n,cp[1])
                    stored=self._ciphers[epoch].encrypt(marker,seq=n,previous=cp[1])
                    new=(n,self._tag(n,cp[1],stored))
                    db.execute('INSERT INTO '+self._table+' VALUES (?,?,?)',(n,stored,new[1]))
                if self._checkpoint.advance(cp,new) is not True or self._checkpoint.read()!=new:
                    raise AuditError('rotation anchor advance uncertain')
                return True
            except Exception as exc:
                self._fault=True
                raise AuditError('context rotation uncertain') from exc
