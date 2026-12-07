"""Native admission checks for the V79 synthetic persistent core candidate."""
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

PASSWORD = b'synthetic-v79-test-passphrase'


@unittest.skipUnless(sys.platform == 'win32', 'native Windows core admission')
class WindowsCoreTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name) / 'state'

    def cli(self, action, password=PASSWORD):
        return subprocess.run(
            [sys.executable, '-W', 'error', '-m', 'bastion.windows_core',
             action, str(self.root), '--passphrase-stdin'],
            input=password + b'\n', capture_output=True, timeout=90,
        )

    def ok(self, action):
        result = self.cli(action)
        self.assertEqual(result.returncode, 0, result.stderr)
        data = json.loads(result.stdout)
        self.assertEqual(data['scope'], 'synthetic-windows-core-lab')
        self.assertIs(data['verified'], True)
        self.assertEqual(data['records'], 0)
        self.assertEqual(data['allowed'], 'clear')
        self.assertIn(data['contained'], ('clear', 'contained'))
        return data

    def snapshot(self):
        return {p.name: p.read_bytes() for p in self.root.iterdir()}

    def test_core_persists_across_processes(self):
        from bastion.windows_core import FILES
        self.assertEqual(self.ok('init')['contained'], 'contained')
        self.assertEqual({p.name for p in self.root.iterdir()}, FILES)
        self.assertEqual(self.ok('verify')['contained'], 'contained')

    def test_wrong_password_and_reinit_preserve_state(self):
        self.ok('init')
        before = self.snapshot()
        self.assertEqual(self.cli('verify', b'wrong-v79-synthetic-passphrase').returncode, 2)
        self.assertEqual(self.cli('init').returncode, 2)
        self.assertEqual(self.snapshot(), before)

    def test_missing_history_refused_without_recreation(self):
        self.ok('init')
        (self.root / 'history').unlink()
        before = self.snapshot()
        self.assertEqual(self.cli('verify').returncode, 2)
        self.assertEqual(self.snapshot(), before)

    def test_pending_sidecar_refused_without_repair(self):
        self.ok('init')
        (self.root / 'containment-journal').write_bytes(b'synthetic pending')
        before = self.snapshot()
        self.assertEqual(self.cli('verify').returncode, 2)
        self.assertEqual(self.snapshot(), before)


if __name__ == '__main__':
    unittest.main()
