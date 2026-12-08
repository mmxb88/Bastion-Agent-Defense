"""Durable exact-scope containment for a trusted local SQLite database."""
from contextlib import closing
from pathlib import Path
from time import time
from threading import Lock
import json
import math
import os
import sqlite3
from .containment import Scope, Result, _identifier


class DurableContainment:
    def __init__(self, path, *, instance, protected_actors=(), protected_assets=(),
                 capacity=256, max_ttl=300, clock=time, initialize=False):
        if not _identifier(instance) or type(capacity) is not int or not 1 <= capacity <= 4096 or type(max_ttl) is not int or not 1 <= max_ttl <= 3600:
            raise ValueError('invalid configuration')
        self._actors = frozenset(protected_actors)
        self._assets = frozenset(protected_assets)
        if not all(_identifier(v) for v in self._actors | self._assets):
            raise ValueError('invalid protected identity')
        self._path = Path(path).absolute()
        # Serialize transactions submitted to this instance. SQLite still
        # arbitrates independent instances and processes; no cached decisions.
        self._transaction_lock = Lock()
        self._clock, self._capacity, self._max_ttl = clock, capacity, max_ttl
        self._config = json.dumps([instance, capacity, max_ttl, sorted(self._actors), sorted(self._assets)], separators=(',', ':'))
        if initialize:
            fd = os.open(self._path, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
            os.close(fd)
            with closing(self._connect()) as db, db:
                db.execute('BEGIN IMMEDIATE')
                db.execute('CREATE TABLE meta (id INTEGER PRIMARY KEY CHECK(id=1), config TEXT NOT NULL, high REAL NOT NULL, revision INTEGER NOT NULL)')
                db.execute('CREATE TABLE active (asset TEXT NOT NULL, actor TEXT NOT NULL, revision INTEGER NOT NULL UNIQUE, expires REAL NOT NULL, PRIMARY KEY(asset,actor))')
                db.execute('INSERT INTO meta VALUES (1,?,0,0)', (self._config,))
        with closing(self._connect()) as db:
            self._meta(db)
            db.execute('SELECT asset,actor,revision,expires FROM active LIMIT 0')

    def _connect(self):
        return sqlite3.connect(self._path.as_uri() + '?mode=rw', uri=True, timeout=2)

    def _meta(self, db):
        row = db.execute('SELECT config,high,revision FROM meta WHERE id=1').fetchone()
        if row is None or row[0] != self._config or type(row[1]) not in (int,float) or not math.isfinite(row[1]) or not 0 <= row[1] < 2**52 or type(row[2]) is not int or not 0 <= row[2] < 2**53:
            raise ValueError('invalid metadata')
        return row[1], row[2]

    def _execute(self, scope, operation, value=0):
        # Bound admission wait; never bypass storage when the queue is busy.
        if not self._transaction_lock.acquire(timeout=2):
            return Result('unavailable')
        try:
            return self._execute_transaction(scope, operation, value)
        finally:
            self._transaction_lock.release()

    def _execute_transaction(self, scope, operation, value=0):
        try:
            with closing(self._connect()) as db, db:
                db.execute('BEGIN IMMEDIATE')
                high, revision = self._meta(db)
                now = self._clock()
                if type(now) not in (int,float) or not math.isfinite(now) or not high <= now < 2**52 - 3600:
                    return Result('unavailable')
                db.execute('UPDATE meta SET high=? WHERE id=1', (now,))
                db.execute('DELETE FROM active WHERE expires <= ?', (now,))
                row = db.execute('SELECT revision,expires FROM active WHERE asset=? AND actor=?', (scope.asset,scope.actor)).fetchone()
                if row is not None and (type(row[0]) is not int or not 0 < row[0] <= revision or type(row[1]) not in (int,float) or not math.isfinite(row[1]) or not now < row[1] <= now + self._max_ttl):
                    return Result('unavailable')
                if operation == 'check':
                    return Result('clear') if row is None else Result('contained', *row)
                if operation == 'revoke':
                    if row is None or row[0] != value:
                        return Result('not_current')
                    db.execute('DELETE FROM active WHERE asset=? AND actor=?', (scope.asset,scope.actor))
                    return Result('revoked', value)
                if scope.actor in self._actors or scope.asset in self._assets:
                    return Result('protected')
                if row is not None:
                    return Result('already_active')
                if db.execute('SELECT COUNT(*) FROM active').fetchone()[0] >= self._capacity:
                    return Result('capacity')
                if revision >= 2**53 - 1:
                    return Result('unavailable')
                revision += 1
                expires = now + value
                db.execute('UPDATE meta SET revision=? WHERE id=1', (revision,))
                db.execute('INSERT INTO active VALUES (?,?,?,?)', (scope.asset,scope.actor,revision,expires))
                return Result('contained', revision, expires)
        except (sqlite3.Error, ValueError, OSError):
            return Result('unavailable')

    def approve(self, scope, ttl, *, approval_id):
        if type(scope) is not Scope or type(ttl) is not int or not 1 <= ttl <= self._max_ttl or not _identifier(approval_id):
            return Result('invalid')
        return self._execute(scope, 'approve', ttl)

    def check(self, scope):
        return self._execute(scope, 'check') if type(scope) is Scope else Result('invalid')

    def observe(self, scopes, *, previous=0):
        """Read-only health observation, never an authorization decision.

        Caller retains the returned clock sample during its own lifetime.
        No expiry purge, persisted clock advance, or database creation.
        Missing/invalid state raises; callers must refuse uncertain health.
        """
        if (type(scopes) is not tuple or not 1 <= len(scopes) <= 16
                or any(type(s) is not Scope for s in scopes)
                or type(previous) not in (int, float) or not math.isfinite(previous)
                or not 0 <= previous < 2**52):
            raise ValueError('invalid observation')
        with closing(sqlite3.connect(self._path.as_uri() + '?mode=ro',
                                     uri=True, timeout=2)) as db:
            db.execute('BEGIN')
            high, revision = self._meta(db)
            now = self._clock()
            if (type(now) not in (int, float) or not math.isfinite(now)
                    or not max(high, previous) <= now < 2**52 - 3600):
                raise ValueError('uncertain observation clock')
            results = []
            for scope in scopes:
                row = db.execute('SELECT revision,expires FROM active WHERE asset=? AND actor=?',
                                 (scope.asset, scope.actor)).fetchone()
                if row is not None and (type(row[0]) is not int or not 0 < row[0] <= revision
                        or type(row[1]) not in (int, float) or not math.isfinite(row[1])
                        or not 0 < row[1] <= now + self._max_ttl):
                    raise ValueError('invalid observed containment')
                results.append(Result('clear') if row is None or row[1] <= now
                               else Result('contained', *row))
            return now, tuple(results)

    def revoke(self, scope, *, revision):
        if type(scope) is not Scope or type(revision) is not int or not 0 < revision < 2**53:
            return Result('invalid')
        return self._execute(scope, 'revoke', revision)
