"""Native SQLite transient-file ownership probe under the actual SCM account.

Synthetic database only, isolated from the persistent core. This is an
environment prerequisite, not continuous monitoring of the product stores.
"""
from contextlib import closing
import ctypes
import os
from pathlib import Path
import re
import sqlite3
import sys
import tempfile


def verify_sidecars(name, sid, data):
    if sys.platform != 'win32' or os.name != 'nt':
        raise RuntimeError('native Windows required')
    if not re.fullmatch(r'BastionScmLab[0-9a-f]{32}', name):
        raise ValueError('disposable lab name required')
    if not re.fullmatch(r'S-1-5-80-(?:[0-9]+-){4}[0-9]+', sid):
        raise ValueError('virtual service SID required')
    data = Path(data)
    if (not data.is_absolute() or data.resolve(strict=True) != data
            or data.name != 'data'
            or data.parent.parent != Path(os.environ['ProgramData']).resolve(strict=True)
            or not data.parent.name.startswith('BastionScmLab-')
            or {p.name for p in data.iterdir()} != {'state', 'secret'}):
        raise ValueError('unexpected synthetic data root')
    from bastion.windows_storage import current_sid, create_root, check_child
    from bastion.windows_admin import _admit
    if current_sid() != sid or ctypes.WinDLL('shell32').IsUserAnAdmin():
        raise ValueError('dedicated unprivileged identity required')
    _admit(data / 'state')
    # No user_as_default_owner: test native default service token ownership.
    with tempfile.TemporaryDirectory(prefix='sidecars-', dir=data) as tmp:
        root = Path(tmp) / 'private'
        create_root(root)
        path = root / 'fixture.db'
        observed = set()

        def verify(filename):
            if not check_child(root, root / filename):
                raise ValueError('unexpected transient file owner')
            observed.add(filename)

        with closing(sqlite3.connect(path)) as db:
            db.execute('PRAGMA temp_store=MEMORY')
            if db.execute('PRAGMA journal_mode=DELETE').fetchone() != ('delete',):
                raise RuntimeError('rollback journal unavailable')
            db.execute('CREATE TABLE sample (value INTEGER)')
            db.execute('INSERT INTO sample VALUES (1)')
            db.commit()
            verify('fixture.db')
            db.execute('BEGIN IMMEDIATE')
            db.execute('UPDATE sample SET value=2')
            verify('fixture.db-journal')
            db.rollback()
            if db.execute('SELECT value FROM sample').fetchone() != (1,):
                raise RuntimeError('rollback mismatch')
            if db.execute('PRAGMA journal_mode=WAL').fetchone() != ('wal',):
                raise RuntimeError('WAL unavailable')
            db.execute('UPDATE sample SET value=3')
            db.commit()
            verify('fixture.db-wal')
            verify('fixture.db-shm')
        with closing(sqlite3.connect(path.as_uri() + '?mode=rw', uri=True)) as db:
            if db.execute('SELECT value FROM sample').fetchone() != (3,):
                raise RuntimeError('reopen mismatch')
        if observed != {'fixture.db', 'fixture.db-journal', 'fixture.db-wal', 'fixture.db-shm'}:
            raise RuntimeError('incomplete transient-file evidence')
    _admit(data / 'state')
    return True
