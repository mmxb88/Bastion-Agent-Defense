"""Actual audit and local checkpoint integration; synthetic local fixtures."""
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from bastion.audit import Audit, AuditError
from bastion.checkpoint_store import CheckpointStore
from bastion.witness import WitnessedCheckpoint
from bastion.admin_journal import AdminJournal
from bastion.admin import Command
from bastion.containment import Scope, Result
from bastion.remote_checkpoint import RemoteCheckpoint
from bastion.remote_witness_client import WitnessClient
from bastion.remote_witness_store import WitnessStore

ZERO = (0, bytes(32))
ONE = (1, b'a' * 32)


class RemoteCheckpointTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        root = Path(tmp.name).resolve()
        self.local_dir = root / 'local'
        self.local_dir.mkdir()
        self.remote_dir = root / 'remote'
        self.remote_dir.mkdir()
        self.client = Ed25519PrivateKey.generate()
        self.signer = Ed25519PrivateKey.generate()
        self.store = WitnessStore(self.remote_dir / 'witness.db', instance='lab',
            stream='admin', client_key=self.client.public_key(), witness_key=self.signer,
            initialize=True)
        self.local = self.open_local(initialize=True)
        self.audit = self.open_audit()
        self.exchange = self.store.handle
        self.remote = self.open_remote()

    def open_local(self, *, initialize=False):
        return WitnessedCheckpoint(*[
            CheckpointStore(self.local_dir / name, key, instance='lab',
                            stream='admin', initialize=initialize)
            for name, key in [('primary', b'p'*32), ('witness', b'w'*32)]])
    
    def open_audit(self):
        return Audit(self.local_dir / 'audit', b'a'*32, stream='admin')

    def open_remote(self, *, stream='admin'):
        return WitnessClient(instance='lab', stream=stream, client_key=self.client,
            witness_key=self.signer.public_key(), exchange=lambda *a: self.exchange(*a))

    def snapshot(self):
        return {p.name: p.read_bytes() for p in self.local_dir.iterdir()}

    def test_exact_agreement_and_stale_cas(self):
        cp = RemoteCheckpoint(self.local, self.remote)
        self.assertEqual(cp.read(), ZERO)
        self.assertTrue(cp.advance(ZERO, ONE))
        self.assertFalse(cp.advance(ZERO, (1, b'b'*32)))
        self.assertEqual(cp.read(), ONE)
        self.assertEqual(RemoteCheckpoint(self.open_local(), self.open_remote()).read(), ONE)

    def test_coordinated_local_restore_refused(self):
        before = self.snapshot()
        cp = RemoteCheckpoint(self.local, self.remote)
        journal = AdminJournal(self.audit, cp.read, cp.advance)
        cmd = Command('operator', 'lab', 'synthetic-nonce', 'approve',
                      Scope('sample', 'contained'), 1, 30, 5)
        self.assertEqual(journal.execute(cmd, lambda: Result('contained', 1)).status, 'contained')
        self.assertEqual(cp.read()[0], 2)
        for name, raw in before.items():
            (self.local_dir / name).write_bytes(raw)
        self.assertEqual(self.snapshot(), before)
        with self.assertRaises(AuditError):
            RemoteCheckpoint(self.open_local(), self.open_remote())
        self.assertEqual(self.snapshot(), before)
        self.assertEqual(self.open_remote().read()[0], 2)

    def test_lost_ack_never_advances_local(self):
        cp = RemoteCheckpoint(self.local, self.remote)
        before = self.snapshot()
        def lose_advance(request, sig):
            result = self.store.handle(request, sig)
            if request.old is not None:
                raise TimeoutError('synthetic lost acknowledgment')
            return result
        self.exchange = lose_advance
        with self.assertRaises(AuditError):
            cp.advance(ZERO, ONE)
        self.assertEqual(self.snapshot(), before)
        self.exchange = self.store.handle
        self.assertEqual(self.open_remote().read(), ONE)
        with self.assertRaises(AuditError):
            cp.read()
        with self.assertRaises(AuditError):
            RemoteCheckpoint(self.open_local(), self.open_remote())

    def test_remote_commit_local_failure(self):
        cp = RemoteCheckpoint(self.local, self.remote)
        before = self.snapshot()
        with patch.object(self.local, 'advance', return_value=False):
            with self.assertRaises(AuditError):
                cp.advance(ZERO, ONE)
        self.assertEqual(self.snapshot(), before)
        self.assertEqual(self.open_remote().read(), ONE)
        with self.assertRaises(AuditError):
            RemoteCheckpoint(self.open_local(), self.open_remote())

    def test_unavailable_at_admission(self):
        before = self.snapshot()
        def unavailable(*args):
            raise ConnectionError('synthetic unavailable witness')
        self.exchange = unavailable
        with self.assertRaises(AuditError):
            RemoteCheckpoint(self.local, self.remote)
        self.assertEqual(self.snapshot(), before)

    def test_wrong_scope(self):
        with self.assertRaises(ValueError):
            RemoteCheckpoint(self.local, self.open_remote(stream='other'))
