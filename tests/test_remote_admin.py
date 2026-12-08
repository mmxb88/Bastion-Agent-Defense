"""Remote-required administrative admission with actual persistent sample state."""
import sys
import tempfile
import unittest
from pathlib import Path
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from bastion.admin import Admin, Command, Credential, authenticate
from bastion.audit import AuditError
from bastion.containment import Scope
from bastion.demo import INSTANCE, ASSET
from bastion.local_admin import CAPACITY, STREAM, remote_components, components
from bastion.local_service import initialize, existing, locked
from bastion.remote_witness_client import WitnessClient
from bastion.remote_witness_store import WitnessStore

PASSWORD = b'synthetic-v82-long-passphrase'


@unittest.skipUnless(sys.platform == 'linux', 'Linux persistent sample')
class RemoteAdminTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        root = Path(tmp.name).resolve()
        self.state = root / 'state'
        initialize(self.state, password=PASSWORD)
        self.client = Ed25519PrivateKey.generate()
        self.signer = Ed25519PrivateKey.generate()
        self.store = WitnessStore(root / 'remote.db', instance=INSTANCE, stream=STREAM,
            client_key=self.client.public_key(), witness_key=self.signer, initialize=True)
        self.exchange = self.store.handle
        self.scope = Scope(ASSET, 'contained')

    def peer(self, *, stream=STREAM):
        return WitnessClient(instance=INSTANCE, stream=stream, client_key=self.client,
            witness_key=self.signer.public_key(), exchange=lambda *a: self.exchange(*a))

    def snapshot(self):
        return {p.name: p.read_bytes() for p in self.state.iterdir()}

    def release(self):
        with locked(self.state):
            keys, _, _, _, _, backend, _ = existing(self.state, password=PASSWORD)
            journal, checkpoint, replay = remote_components(self.state, keys, self.peer())
            current = backend.check(self.scope)
            self.assertEqual(current.status, 'contained')
            credential = Credential(keys['admin-command'], frozenset({ASSET}),
                                    frozenset({'revoke'}))
            # Use the same clock for command validity and replay reservation.
            admin = Admin(backend, {'operator': credential}, audience=INSTANCE,
                          clock=lambda: 100, capacity=CAPACITY,
                          replay_store=replay, journal=journal)
            command = Command('operator', INSTANCE, 'v82-release', 'revoke',
                              self.scope, 99, 120, current.revision)
            result = admin.execute(command, authenticate(command, credential.secret))
            self.assertEqual(result.status, 'revoked')
            self.assertEqual(backend.check(self.scope).status, 'clear')
            self.assertEqual(checkpoint.read()[0], 2)

    def test_real_administration_and_reopen(self):
        self.release()
        with locked(self.state):
            keys, _, _, _, _, backend, _ = existing(self.state, password=PASSWORD)
            _, cp, _ = remote_components(self.state, keys, self.peer())
            self.assertEqual(cp.read()[0], 2)
            self.assertEqual(backend.check(self.scope).status, 'clear')

    def test_complete_local_restore_refused(self):
        before = self.snapshot()
        self.release()
        self.assertEqual(set(self.snapshot()), set(before))
        for name, raw in before.items():
            (self.state / name).write_bytes(raw)
        with locked(self.state):
            keys, *_ = existing(self.state, password=PASSWORD)
            # The old local-only profile still accepts its self-consistent state.
            # The trusted remote-required caller must not select that profile.
            self.assertEqual(components(self.state, keys)[1].read()[0], 0)
            restored = self.snapshot()
            with self.assertRaises(AuditError):
                remote_components(self.state, keys, self.peer())
            self.assertEqual(self.snapshot(), restored)
        self.assertEqual(self.peer().read()[0], 2)

    def test_missing_remote_and_scope_refused(self):
        with locked(self.state):
            keys, *_ = existing(self.state, password=PASSWORD)
            before = self.snapshot()
            for remote in (None, self.peer(stream='other')):
                with self.assertRaises(ValueError):
                    remote_components(self.state, keys, remote)
            self.assertEqual(self.snapshot(), before)

    def test_remote_outage_refused_without_effect(self):
        def unavailable(*args):
            raise ConnectionError('synthetic unavailable witness')
        self.exchange = unavailable
        with locked(self.state):
            keys, *_ = existing(self.state, password=PASSWORD)
            before = self.snapshot()
            with self.assertRaises(AuditError):
                remote_components(self.state, keys, self.peer())
            self.assertEqual(self.snapshot(), before)
