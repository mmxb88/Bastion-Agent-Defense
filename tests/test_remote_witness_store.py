import sqlite3
import tempfile
import unittest
from concurrent.futures import ThreadPoolExecutor
from contextlib import closing
from pathlib import Path
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from bastion.remote_witness_protocol import (
    WitnessProtocolError, fresh_request, sign_request, verify_response,
)
from bastion.remote_witness_store import WitnessStore

ZERO = (0, bytes(32))
ONE = (1, b'a' * 32)
OTHER = (1, b'b' * 32)


class StoreTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.path = Path(tmp.name).resolve() / 'witness.db'
        self.client = Ed25519PrivateKey.generate()
        self.signer = Ed25519PrivateKey.generate()
        self.store = self.open(initialize=True)

    def open(self, **kwargs):
        options = dict(instance='lab', stream='admin', client_key=self.client.public_key(),
                       witness_key=self.signer)
        options.update(kwargs)
        return WitnessStore(self.path, **options)

    def call(self, store, request):
        reply, sig = store.handle(request, sign_request(request, self.client))
        return verify_response(request, reply, sig, self.signer.public_key())

    def read(self, store):
        return self.call(store, fresh_request('lab', 'admin'))

    def advance(self):
        return fresh_request('lab', 'admin', old=ZERO, new=ONE)

    def test_persistence_and_replayed_advance(self):
        request = self.advance()
        self.assertEqual(self.call(self.store, request), ('advanced', ONE))
        reopened = self.open()
        self.assertEqual(self.read(reopened), ('read', ONE))
        self.assertEqual(self.call(reopened, request), ('conflict', ONE))

    def test_atomic_competing_writers(self):
        second = self.open()
        other = fresh_request('lab', 'admin', old=ZERO, new=OTHER)
        with ThreadPoolExecutor(max_workers=2) as pool:
            results = [pool.submit(self.call, s, r) for s, r in
                       [(self.store, self.advance()), (second, other)]]
            results = [f.result(timeout=5) for f in results]
        self.assertEqual(sorted(s for s, _ in results), ['advanced', 'conflict'])
        self.assertEqual(results[0][1], results[1][1])
        self.assertEqual(self.read(self.open())[1], results[0][1])

    def test_wrong_signature_no_mutation(self):
        before = self.path.read_bytes()
        request = self.advance()
        with self.assertRaises(InvalidSignature):
            self.store.handle(request, sign_request(request, self.signer))
        self.assertEqual(self.path.read_bytes(), before)

    def test_no_reset_or_recreation(self):
        before = self.path.read_bytes()
        with self.assertRaises(FileExistsError):
            self.open(initialize=True)
        self.assertEqual(self.path.read_bytes(), before)
        self.path.unlink()
        with self.assertRaises(sqlite3.OperationalError):
            self.open()
        self.assertFalse(self.path.exists())

    def test_wrong_scope_or_client_on_reopen(self):
        before = self.path.read_bytes()
        for kwargs in [dict(instance='other'), dict(stream='other'),
                       dict(client_key=Ed25519PrivateKey.generate().public_key()),
                       dict(witness_key=Ed25519PrivateKey.generate())]:
            with self.assertRaises(InvalidSignature):
                self.open(**kwargs)
        self.assertEqual(self.path.read_bytes(), before)

    def test_corruption_refused(self):
        with closing(sqlite3.connect(self.path)) as db, db:
            db.execute('UPDATE witness SET sig=?', (bytes(64),))
        before = self.path.read_bytes()
        with self.assertRaises(InvalidSignature):
            self.open()
        self.assertEqual(self.path.read_bytes(), before)

    def test_live_rollback_refused_after_restart_limitation(self):
        original = self.path.read_bytes()
        self.assertEqual(self.call(self.store, self.advance()), ('advanced', ONE))
        self.path.write_bytes(original)
        with self.assertRaises(WitnessProtocolError):
            self.read(self.store)
        # A restored server database plus its still-trusted key can fool a
        # fresh server process. This negative control defines the trust boundary.
        self.assertEqual(self.read(self.open()), ('read', ZERO))

    def test_distinct_keys_required(self):
        with self.assertRaises(WitnessProtocolError):
            self.open(client_key=self.signer.public_key())
