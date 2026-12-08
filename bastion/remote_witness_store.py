"""Single-stream persistent witness. Trusted server directory and keys required.

No transport, reset endpoint, or automatic recovery. A server-side rollback
across restarts is outside this component's guarantee.
"""
from contextlib import closing
import os
from pathlib import Path
import sqlite3
from threading import Lock
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey, Ed25519PublicKey,
)
from .remote_witness_protocol import (
    _name, _checkpoint, _encode, verify_request, sign_response,
    WitnessProtocolError,
)


class WitnessStore:
    def __init__(self, path, *, instance, stream, client_key, witness_key,
                 initialize=False):
        self._instance, self._stream = _name(instance), _name(stream)
        if (not isinstance(client_key, Ed25519PublicKey)
                or not isinstance(witness_key, Ed25519PrivateKey)
                or client_key.public_bytes_raw() == witness_key.public_key().public_bytes_raw()
                or type(initialize) is not bool):
            raise WitnessProtocolError('invalid independent witness keys')
        self._client, self._signer = client_key, witness_key
        self._path = Path(path).absolute()
        if self._path.resolve() != self._path:
            raise WitnessProtocolError('aliased witness path')
        self._lock, self._high = Lock(), None
        if initialize:
            fd = os.open(self._path, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
            os.close(fd)
            with closing(self._connect()) as db, db:
                db.execute('CREATE TABLE witness (id INTEGER PRIMARY KEY CHECK(id=1), seq INTEGER NOT NULL, digest BLOB NOT NULL, sig BLOB NOT NULL)')
                cp = (0, bytes(32))
                db.execute('INSERT INTO witness VALUES (1,?,?,?)', (*cp, self._tag(cp)))
        with closing(self._connect()) as db:
            self._read(db)

    def _connect(self):
        return sqlite3.connect(self._path.as_uri() + '?mode=rw', uri=True, timeout=2)

    def _payload(self, cp):
        return _encode(['bastion-witness-storage-v1', self._instance, self._stream,
                        self._client.public_bytes_raw().hex(), _checkpoint(cp)])

    def _tag(self, cp):
        return self._signer.sign(self._payload(cp))

    def _read(self, db):
        rows = db.execute('SELECT id,seq,digest,sig FROM witness LIMIT 2').fetchall()
        if len(rows) != 1 or rows[0][0] != 1:
            raise WitnessProtocolError('invalid stored witness')
        _, seq, digest, sig = rows[0]
        cp = (seq, digest)
        self._signer.public_key().verify(sig, self._payload(cp))
        if self._high is not None and (seq < self._high[0] or
                (seq == self._high[0] and cp != self._high)):
            raise WitnessProtocolError('witness rollback')
        self._high = cp
        return cp

    def handle(self, request, signature):
        """Authenticate first; commit before acknowledging; no implicit repair."""
        verify_request(request, signature, self._client,
                       instance=self._instance, stream=self._stream)
        with self._lock, closing(self._connect()) as db:
            with db:
                db.execute('BEGIN IMMEDIATE')
                cp = self._read(db)
                if request.old is None:
                    status = 'read'
                elif cp != request.old:
                    status = 'conflict'
                else:
                    cp = request.new
                    db.execute('UPDATE witness SET seq=?,digest=?,sig=? WHERE id=1',
                               (*cp, self._tag(cp)))
                    status = 'advanced'
            self._high = cp
            return sign_response(request, status, cp, self._signer)
