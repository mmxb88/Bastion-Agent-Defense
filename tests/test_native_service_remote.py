"""V82 native Windows lease with mandatory signed witness, isolated lab only."""
import secrets
import sys
import tempfile
import unittest
from pathlib import Path

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from bastion.audit import AuditError
from bastion.remote_witness_client import WitnessClient
from bastion.remote_witness_store import WitnessStore
from bastion.service_core import CoreLease, open_windows_core_remote
from bastion.demo import INSTANCE
from bastion.local_admin import STREAM

ZERO = (0, bytes(32))
ONE = (1, b'a' * 32)


class RequiredRemoteProfileTests(unittest.TestCase):
    def test_missing_or_wrong_scope_never_enters_native_path(self):
        from unittest.mock import patch
        signer, client = Ed25519PrivateKey.generate(), Ed25519PrivateKey.generate()
        wrong = WitnessClient(instance=INSTANCE, stream='wrong',
            client_key=client, witness_key=signer.public_key(), exchange=lambda *a: None)
        with patch('bastion.service_core._open_windows_core') as native:
            for remote in (None, wrong):
                with self.assertRaises(ValueError):
                    open_windows_core_remote('state', 'sid', lambda: b'', remote)
            native.assert_not_called()


@unittest.skipUnless(sys.platform == 'win32', 'native Windows required')
class NativeRemoteLeaseTests(unittest.TestCase):
    def test_required_remote_admission_and_uncertain_shutdown(self):
        from bastion.windows_admin import operation, _keys
        from bastion.windows_owner import user_as_default_owner
        from bastion.windows_storage import current_sid
        from bastion.windows_service_secret import provision, provider
        from bastion.local_service import _components
        from bastion.windows_evidence import locked

        password = secrets.token_hex(32).encode('ascii')
        sid = current_sid()
        name = 'BastionV82Lab'
        with tempfile.TemporaryDirectory(prefix='bastion-v82-') as tmp:
            root = Path(tmp).resolve()
            state, secret_dir = root / 'state', root / 'secret'
            operation(state, password, 'init')
            signer, client = Ed25519PrivateKey.generate(), Ed25519PrivateKey.generate()
            server = WitnessStore(root / 'remote.db', instance=INSTANCE, stream=STREAM,
                client_key=client.public_key(), witness_key=signer, initialize=True)

            def peer(exchange=server.handle):
                return WitnessClient(instance=INSTANCE, stream=STREAM,
                    client_key=client, witness_key=signer.public_key(), exchange=exchange)

            def snapshot(*, lock_held=False):
                # Windows denies reading the locked byte, even in this process.
                # Verify all other files while admitted and the lock separately
                # before admission and after its release.
                return {p.name: p.read_bytes() for p in state.iterdir()
                        if not (lock_held and p.name == 'lock')}

            def outage(*args):
                raise ConnectionError('synthetic network outage')

            with user_as_default_owner():
                provision(secret_dir, sid, name, password)
                read = provider(secret_dir, sid, name)
                before = snapshot()
                with self.assertRaises(AuditError):
                    CoreLease(lambda: open_windows_core_remote(
                        state, sid, read, peer(outage))).admit()
                self.assertEqual(snapshot(), before)
                store, _, _ = _components(state, _keys(state, password))
                generation = store._anchor()[0]
                lease = CoreLease(lambda: open_windows_core_remote(
                    state, sid, read, peer()))
                self.assertTrue(lease.admit())
                self.assertTrue(lease.shutdown())
                self.assertEqual(store._anchor()[0], generation + 1)
                lease = CoreLease(lambda: open_windows_core_remote(
                    state, sid, read, peer()))
                lock_before = (state / 'lock').read_bytes()
                self.assertTrue(lease.admit())
                try:
                    before = snapshot(lock_held=True)
                    # A separately authenticated synthetic writer creates divergence
                    # while the offline core is admitted. No repair is allowed.
                    self.assertTrue(peer().advance(ZERO, ONE))
                    with self.assertRaises(AuditError):
                        lease.shutdown()
                finally:
                    # Release the lease even if an earlier fixture assertion fails.
                    if lease._context is not None:
                        lease.shutdown()
                before['lock'] = lock_before
                self.assertEqual(snapshot(), before)
                self.assertEqual(store._anchor()[0], generation + 1)
                with locked(state):
                    pass
                with self.assertRaises(AuditError):
                    CoreLease(lambda: open_windows_core_remote(
                        state, sid, read, peer())).admit()
                self.assertEqual(snapshot(), before)
                self.assertEqual(peer().read(), ONE)
