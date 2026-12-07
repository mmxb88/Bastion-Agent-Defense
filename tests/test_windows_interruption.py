"""Candidate native Windows crash-boundary tests, synthetic temporary data only."""
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

PASSWORD = b'synthetic-v78-test-passphrase'
EXIT = 77

# Fault injection is confined to a disposable child interpreter.
CHILD = r'''
import os
from pathlib import Path
import sys
from bastion import windows_evidence as lab
from bastion.context_journal import ContextJournal
from bastion.witness import WitnessedCheckpoint

root = Path(sys.argv[1])
point = sys.argv[2]
password = sys.stdin.buffer.readline().rstrip(b'\r\n')

def stop():
    os._exit(77)

if point == 'lock':
    with lab.locked(root):
        stop()
elif point == 'init-before-vault':
    original = lab._write
    def write(root, name, data):
        if name == 'credentials.vault':
            stop()
        return original(root, name, data)
    lab._write = write
    lab.operation(root, password, 'init')
elif point == 'journal-before-anchor':
    def advance(self, old, new):
        stop()
    WitnessedCheckpoint.advance = advance
    lab.operation(root, password, 'append')
elif point == 'after-record':
    original = ContextJournal.record
    def record(self, *args, **kwargs):
        original(self, *args, **kwargs)
        stop()
    ContextJournal.record = record
    lab.operation(root, password, 'append')
raise RuntimeError('requested fault boundary not reached')
'''


@unittest.skipUnless(sys.platform == 'win32', 'native Windows interruption evidence')
class WindowsInterruptionTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name) / 'state'

    def execute(self, args):
        return subprocess.run(
            [sys.executable, '-W', 'error', *args],
            input=PASSWORD + b'\n', capture_output=True, timeout=90,
        )

    def cli(self, action):
        return self.execute([
            '-m', 'bastion.windows_evidence', action, str(self.root),
            '--passphrase-stdin',
        ])

    def ok(self, action, count):
        result = self.cli(action)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(json.loads(result.stdout), {
            'scope': 'synthetic-windows-evidence-lab',
            'records': count, 'verified': True,
        })

    def interrupt(self, point):
        result = self.execute(['-c', CHILD, str(self.root), point])
        self.assertEqual(result.returncode, EXIT, result.stderr)

    def snapshot(self):
        return {p.name: p.read_bytes() for p in self.root.iterdir()}

    def refused_without_changes(self, action):
        before = self.snapshot()
        result = self.cli(action)
        self.assertEqual(result.returncode, 2, result.stderr)
        self.assertEqual(self.snapshot(), before)

    def test_abrupt_exit_releases_process_lock(self):
        self.ok('init', 0)
        self.interrupt('lock')
        self.ok('verify', 0)
        self.ok('append', 1)

    def test_partial_initialization_preserved(self):
        self.interrupt('init-before-vault')
        self.assertFalse((self.root / 'credentials.vault').exists())
        for action in ('verify', 'append', 'init'):
            self.refused_without_changes(action)

    def test_committed_journal_without_anchors_refused(self):
        self.ok('init', 0)
        before = self.snapshot()
        self.interrupt('journal-before-anchor')
        after = self.snapshot()
        self.assertNotEqual(after['journal'], before['journal'])
        for name in ('primary', 'witness', 'credentials.vault'):
            self.assertEqual(after[name], before[name])
        for action in ('verify', 'append', 'init'):
            self.refused_without_changes(action)

    def test_committed_record_survives_abrupt_exit(self):
        self.ok('init', 0)
        self.interrupt('after-record')
        self.ok('verify', 1)
        self.ok('append', 2)


if __name__ == '__main__':
    unittest.main()
