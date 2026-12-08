"""Bounded local HMAC audit chain with externally retained checkpoints."""
import hmac
import json
import sqlite3
from pathlib import Path
from contextlib import closing
from .containment import _identifier

ZERO = bytes(32)


class AuditError(RuntimeError):
    pass


class Audit:
    def __init__(self, path, key, *, stream, capacity=10000, existing_only=False):
        if type(key) is not bytes or len(key) < 32 or not _identifier(stream):
            raise ValueError('invalid audit credentials')
        if type(capacity) is not int or not 1 <= capacity <= 100000:
            raise ValueError('invalid capacity')
        if type(existing_only) is not bool:
            raise ValueError('invalid audit open mode')
        if str(path) == ':memory:':
            raise ValueError('persistent path required')
        self._path, self._key, self._stream, self._capacity = path, key, stream, capacity
        self._existing_only = existing_only
        if existing_only:
            self._path = Path(path).absolute()
        with closing(self._connect()) as db, db:
            if existing_only:
                db.execute('SELECT seq,payload,tag FROM audit LIMIT 0')
            else:
                db.execute('CREATE TABLE IF NOT EXISTS audit (seq INTEGER PRIMARY KEY, payload TEXT NOT NULL, tag BLOB NOT NULL)')

    def _connect(self):
        if self._existing_only:
            return sqlite3.connect(self._path.as_uri()+'?mode=rw',uri=True,timeout=2)
        return sqlite3.connect(self._path)

    def _tag(self, seq, prev, payload):
        data = json.dumps(['bastion-audit-v1', self._stream, seq, prev.hex(), payload],
                          ensure_ascii=True, separators=(',', ':')).encode('ascii')
        return hmac.digest(self._key, data, 'sha256')

    def _scan(self, db, checkpoint):
        if type(checkpoint) is not tuple or len(checkpoint) != 2:
            raise ValueError('invalid checkpoint')
        n, expected = checkpoint
        if type(n) is not int or n < 0 or type(expected) is not bytes or len(expected) != 32 or (n == 0 and expected != ZERO):
            raise ValueError('invalid checkpoint')
        prev, count = ZERO, 0
        matched = n == 0
        for seq, payload, tag in db.execute('SELECT seq,payload,tag FROM audit ORDER BY seq LIMIT ?', (self._capacity + 1,)):
            count += 1
            if count > self._capacity or seq != count or type(payload) is not str or len(payload) > 4096 or type(tag) is not bytes or len(tag) != 32:
                raise AuditError('invalid chain')
            if not hmac.compare_digest(self._tag(seq, prev, payload), tag):
                raise AuditError('invalid authentication')
            prev = tag
            if seq == n:
                matched = hmac.compare_digest(tag, expected)
        if not matched:
            raise AuditError('checkpoint mismatch')
        return count, prev

    def verify(self, checkpoint):
        with closing(self._connect()) as db:
            db.execute('BEGIN')
            return self._scan(db, checkpoint)

    def last_payload(self, checkpoint):
        """Return the final authenticated payload only at an exact checkpoint."""
        with closing(self._connect()) as db:
            db.execute('BEGIN')
            if self._scan(db, checkpoint) != checkpoint:
                raise AuditError('unanchored audit tail')
            if checkpoint[0] == 0:
                return None
            return db.execute('SELECT payload FROM audit WHERE seq=?', (checkpoint[0],)).fetchone()[0]

    def recent_payloads(self, checkpoint, *, limit=20):
        """Return a bounded ascending suffix of an exactly anchored chain.

        Verify the complete chain and read the suffix in the same transaction.
        This is a trusted internal API, not an operator-facing export.
        """
        if type(limit) is not int or not 1 <= limit <= 20:
            raise ValueError('invalid history limit')
        with closing(self._connect()) as db:
            db.execute('BEGIN')
            if self._scan(db, checkpoint) != checkpoint:
                raise AuditError('unanchored audit tail')
            return tuple(db.execute(
                'SELECT seq,payload FROM audit WHERE seq>? ORDER BY seq LIMIT ?',
                (max(0,checkpoint[0]-limit),limit)))

    def append(self, *, operation, asset, actor, outcome, checkpoint):
        fields = (operation, asset, actor, outcome)
        if not all(_identifier(v) for v in fields):
            raise ValueError('invalid event')
        payload = json.dumps(fields, ensure_ascii=True, separators=(',', ':'))
        if len(payload) > 4096:
            raise ValueError('event too large')
        with closing(self._connect()) as db, db:
            db.execute('BEGIN IMMEDIATE')
            count, prev = self._scan(db, checkpoint)
            if count >= self._capacity:
                raise AuditError('audit capacity')
            tag = self._tag(count + 1, prev, payload)
            db.execute('INSERT INTO audit VALUES (?,?,?)', (count + 1, payload, tag))
            return count + 1, tag
