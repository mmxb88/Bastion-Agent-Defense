"""Native Windows admission tests for synthetic offline administration."""
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

PASSWORD = b'synthetic-v80-test-passphrase'


@unittest.skipUnless(sys.platform == 'win32', 'native Windows admin lab')
class WindowsAdminTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name) / 'state'

    def cli(self, action, *args, password=PASSWORD):
        return subprocess.run(
            [sys.executable, '-W', 'error', '-m', 'bastion.windows_admin',
             action, str(self.root), '--passphrase-stdin', *args],
            input=password + b'\n', capture_output=True, timeout=90)

    def ok(self, action, *args):
        p = self.cli(action, *args)
        self.assertEqual(p.returncode, 0, p.stderr)
        data = json.loads(p.stdout)
        self.assertEqual(data['scope'], 'synthetic-windows-admin-lab')
        return data

    def snapshot(self):
        return {p.name: p.read_bytes() for p in self.root.iterdir()}

    def test_authenticated_containment_and_release(self):
        self.assertEqual(self.ok('init')['audit_records'], 0)
        result = self.ok('contain', '--value', '300')
        self.assertEqual((result['status'], result['audit_records']), ('contained', 2))
        self.assertEqual(self.ok('status')['revision'], result['revision'])
        result = self.ok('release', '--value', str(result['revision']))
        self.assertEqual((result['status'], result['audit_records']), ('revoked', 4))
        self.assertEqual(self.ok('status')['status'], 'clear')

    def test_protected_actor(self):
        self.ok('init')
        result = self.ok('contain', '--actor', 'allowed', '--value', '300')
        self.assertEqual((result['status'], result['audit_records']), ('protected', 2))
        self.assertEqual(self.ok('status', '--actor', 'allowed')['status'], 'clear')

    def test_wrong_password_and_missing_witness_preserve_state(self):
        self.ok('init')
        before = self.snapshot()
        self.assertEqual(self.cli('contain', '--value', '300',
                                  password=b'wrong-synthetic-v80-passphrase').returncode, 2)
        self.assertEqual(self.snapshot(), before)
        (self.root / 'admin-witness').unlink()
        before = self.snapshot()
        self.assertEqual(self.cli('status').returncode, 2)
        self.assertEqual(self.snapshot(), before)


    def test_replay_rejected_after_reopening_admin_stores(self):
        self.ok('init')
        # Dedicated child; use a fixed synthetic command clock rather than a
        # race against a 30-second validity window on a loaded runner.
        script = """
from pathlib import Path
import sys
from bastion.admin import Admin, Command, Credential, authenticate
from bastion.containment import Scope
from bastion.demo import ASSET, INSTANCE
from bastion.local_admin import CAPACITY, components
from bastion.local_service import _components
from bastion.windows_admin import _admit, _keys
from bastion.windows_evidence import locked
from bastion.windows_owner import user_as_default_owner

root = Path(sys.argv[1])
password = sys.stdin.buffer.readline().rstrip()
with user_as_default_owner(), locked(root):
    _admit(root)
    keys = _keys(root, password)
    credential = Credential(keys['admin-command'], frozenset({ASSET}), frozenset({'approve'}))
    command = Command('local-admin', INSTANCE, 'synthetic-replay-v80',
                      'approve', Scope(ASSET, 'contained'), 1000, 1060, 300)
    tag = authenticate(command, credential.secret)
    for expected in ('contained', 'replay'):
        _, backend, _ = _components(root, keys)
        journal, checkpoint, replay = components(root, keys, windows_lab=True)
        admin = Admin(backend, {'local-admin': credential}, audience=INSTANCE,
                      clock=lambda: 1001, capacity=CAPACITY,
                      replay_store=replay, journal=journal)
        result = admin.execute(command, tag)
        if result.status != expected or checkpoint.read()[0] != 2:
            raise RuntimeError('unexpected replay result')
    _admit(root)
"""
        p = subprocess.run([sys.executable, '-W', 'error', '-c', script, str(self.root)],
                           input=PASSWORD + b'\n', capture_output=True, timeout=90)
        self.assertEqual(p.returncode, 0, p.stderr)
        self.assertEqual(self.ok('status')['audit_records'], 2)


if __name__ == '__main__':
    unittest.main()
