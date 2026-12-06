"""Persistent, bounded nonce reservation for a trusted local database."""
from contextlib import closing
from pathlib import Path
import math
import os
import sqlite3
from .containment import _identifier


class ReplayStore:
    def __init__(self, path, *, audience, capacity=4096, initialize=False):
        if not _identifier(audience) or type(capacity) is not int or not 1 <= capacity <= 65536:
            raise ValueError('invalid replay configuration')
        self.path = Path(path).absolute()
        self.audience, self.capacity = audience, capacity
        if initialize:
            fd = os.open(self.path, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
            os.close(fd)
            with closing(self._connect()) as db, db:
                db.execute('CREATE TABLE meta (id INTEGER PRIMARY KEY CHECK(id=1), audience TEXT NOT NULL, capacity INTEGER NOT NULL, high REAL NOT NULL)')
                db.execute('CREATE TABLE nonces (key_id TEXT NOT NULL, nonce TEXT NOT NULL, expires INTEGER NOT NULL, PRIMARY KEY(key_id,nonce))')
                db.execute('INSERT INTO meta VALUES (1,?,?,0)', (audience, capacity))
        with closing(self._connect()) as db:
            self._high(db)

    def _connect(self):
        return sqlite3.connect(self.path.as_uri() + '?mode=rw', uri=True, timeout=2)

    def _high(self, db):
        row = db.execute('SELECT audience,capacity,high FROM meta WHERE id=1').fetchone()
        if row is None or row[:2] != (self.audience, self.capacity) or not isinstance(row[2], (int,float)) or not math.isfinite(row[2]) or row[2] < 0:
            raise ValueError('invalid replay metadata')
        return row[2]

    def reserve(self, key_id, nonce, issued, expires, now):
        if not _identifier(key_id) or not _identifier(nonce) or any(type(v) is not int or not 0 < v < 2**53 for v in (issued, expires)) or type(now) not in (int,float) or not math.isfinite(now) or not 0 <= now < 2**53:
            return 'invalid'
        with closing(self._connect()) as db, db:
            db.execute('BEGIN IMMEDIATE')
            if now < self._high(db):
                return 'unavailable'
            db.execute('UPDATE meta SET high=? WHERE id=1', (now,))
            if not issued <= now < expires:
                return 'expired_or_future'
            db.execute('DELETE FROM nonces WHERE expires <= ?', (now,))
            if db.execute('SELECT 1 FROM nonces WHERE key_id=? AND nonce=?', (key_id, nonce)).fetchone():
                return 'replay'
            if db.execute('SELECT COUNT(*) FROM nonces').fetchone()[0] >= self.capacity:
                return 'capacity'
            db.execute('INSERT INTO nonces VALUES (?,?,?)', (key_id, nonce, expires))
            return 'reserved'
