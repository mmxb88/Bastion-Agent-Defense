"""Persistent authenticated audit anchor; separate trusted storage required."""
import hmac
import json
import os
import sqlite3
from contextlib import closing
from pathlib import Path
from threading import Lock
from .audit import ZERO, AuditError
from .containment import _identifier


def _valid(cp):
    return (type(cp) is tuple and len(cp) == 2 and type(cp[0]) is int
            and 0 <= cp[0] < 2**63-1 and type(cp[1]) is bytes
            and len(cp[1]) == 32 and (cp[0] != 0 or cp[1] == ZERO))


class CheckpointStore:
    """Single stream, atomic compare-and-advance; never creates on reopen."""
    def __init__(self, path, key, *, instance, stream, initialize=False):
        if type(key) is not bytes or len(key) < 32 or not all(_identifier(x) for x in (instance, stream)) or type(initialize) is not bool:
            raise ValueError('invalid anchor configuration')
        self._path = Path(path).absolute()
        self._key, self._instance, self._stream = key, instance, stream
        self._lock, self._high = Lock(), None
        if initialize:
            fd = os.open(self._path, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
            os.close(fd)
            with closing(self._connect()) as db, db:
                db.execute('CREATE TABLE anchor (id INTEGER PRIMARY KEY CHECK(id=1), seq INTEGER NOT NULL, digest BLOB NOT NULL, mac BLOB NOT NULL)')
                db.execute('INSERT INTO anchor VALUES (1,?,?,?)', (0, ZERO, self._tag((0,ZERO))))
        self.read()

    def _connect(self):
        return sqlite3.connect(self._path.as_uri() + '?mode=rw', uri=True, timeout=2)

    def _tag(self, cp):
        payload = json.dumps(['bastion-anchor-v1', self._instance, self._stream, cp[0], cp[1].hex()],
                             ensure_ascii=True, separators=(',', ':')).encode('ascii')
        return hmac.digest(self._key, payload, 'sha256')

    def _read(self, db):
        rows = db.execute('SELECT id,seq,digest,mac FROM anchor LIMIT 2').fetchall()
        if len(rows) != 1:
            raise AuditError('invalid anchor rows')
        row = rows[0]
        cp = (row[1],row[2])
        if row[0] != 1 or not _valid(cp) or type(row[3]) is not bytes or not hmac.compare_digest(row[3], self._tag(cp)):
            raise AuditError('invalid anchor authentication')
        if self._high is not None and (cp[0] < self._high[0] or (cp[0] == self._high[0] and cp != self._high)):
            raise AuditError('anchor rollback')
        return cp

    def read(self):
        with self._lock, closing(self._connect()) as db:
            cp = self._read(db)
            self._high = cp
            return cp

    def advance(self, old, new):
        if not _valid(old) or not _valid(new) or new[0] != old[0]+1:
            raise ValueError('invalid anchor transition')
        with self._lock, closing(self._connect()) as db:
            with db:
                db.execute('BEGIN IMMEDIATE')
                cp = self._read(db)
                self._high = cp
                if cp != old:
                    return False
                db.execute('UPDATE anchor SET seq=?,digest=?,mac=? WHERE id=1', (new[0],new[1],self._tag(new)))
            self._high = new
            return True
