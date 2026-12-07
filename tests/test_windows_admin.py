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


if __name__ == '__main__':
    unittest.main()
