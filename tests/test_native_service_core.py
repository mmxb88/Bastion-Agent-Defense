"""Native V81 DPAPI/core lease qualification; not an SCM registration test."""
import secrets
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path


@unittest.skipUnless(sys.platform == 'win32', 'native Windows required')
class NativeServiceCoreTests(unittest.TestCase):
    def test_dpapi_core_lease_restart_and_refusal(self):
        from bastion.windows_admin import operation, _keys
        from bastion.windows_owner import user_as_default_owner
        from bastion.windows_storage import current_sid
        from bastion.windows_service_secret import provision, provider
        from bastion.service_core import CoreLease, open_windows_core
        from bastion.local_service import _components

        password = secrets.token_hex(32).encode('ascii')
        sid = current_sid()
        name = 'BastionV81Lab'
        with tempfile.TemporaryDirectory(prefix='bastion-v81-') as tmp:
            root = Path(tmp).resolve()
            state, secret_dir = root / 'state', root / 'secret'
            operation(state, password, 'init')
            # Isolated test process only: align default owner, as in V77-V80.
            # This does not qualify a real SCM service identity.
            with user_as_default_owner():
                provision(secret_dir, sid, name, password)
                read = provider(secret_dir, sid, name)
                self.assertEqual(read(), password)
                self.assertNotIn(password, (secret_dir / 'secret.dpapi').read_bytes())
                before = {p.name: p.read_bytes() for p in state.iterdir()}
                wrong = provider(secret_dir, sid, 'OtherV81Lab')
                with self.assertRaises((OSError, ValueError)):
                    CoreLease(lambda: open_windows_core(state, sid, wrong)).admit()
                self.assertEqual(before, {p.name: p.read_bytes() for p in state.iterdir()})
                store, _, _ = _components(state, _keys(state, password))
                initial = store._anchor()[0]
                stages = []
                for cycle in range(2):
                    lease = CoreLease(lambda: open_windows_core(
                        state, sid, read, progress=lambda: stages.append(True)))
                    self.assertTrue(lease.admit())
                    # A separate process must be unable to obtain this lock.
                    code = "from bastion.windows_evidence import locked; import sys\nwith locked(sys.argv[1]): pass"
                    p = subprocess.run([sys.executable, '-W', 'error', '-c', code, str(state)],
                                       capture_output=True, timeout=60)
                    self.assertNotEqual(p.returncode, 0)
                    self.assertIn(b'locking', p.stderr)
                    self.assertTrue(lease.shutdown())
                    self.assertEqual(store._anchor()[0], initial + cycle + 1)
                self.assertGreater(len(stages), 10)


if __name__ == '__main__':
    unittest.main()
