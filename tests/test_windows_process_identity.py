"""Identity comparison and actual synthetic Windows process observation."""
import os
import subprocess
import sys
import unittest
from bastion.windows_process_identity import ProcessIdentity, relation, inspect_identity
from bastion.windows_process_sensor import inventory
from bastion.process_changes import ProcessChanges


class IdentityTests(unittest.TestCase):
    def test_creation_distinguishes_reused_pid(self):
        old = ProcessIdentity(42, 100)
        self.assertEqual(relation(old, ProcessIdentity(42, 100)), 'same_observed_instance')
        self.assertEqual(relation(old, ProcessIdentity(42, 101)), 'different_creation')
        self.assertEqual(relation(old, ProcessIdentity(43, 100)), 'different_pid')
        self.assertEqual(relation(old, None), 'uncertain')
        self.assertEqual(relation(None, old), 'uncertain')

    def test_invalid_identity_and_no_pid_only_fallback(self):
        for pid in (False, 0, -1, 2**32, '42'):
            with self.assertRaises(ValueError):
                inspect_identity(pid)
        for stamp in (False, 0, -1, 2**64, 1.0):
            with self.assertRaises(ValueError):
                ProcessIdentity(42, stamp)
        with self.assertRaises(ValueError):
            relation(None, 42)
        with self.assertRaises(ValueError):
            relation(ProcessIdentity(42, 100), 42)


@unittest.skipUnless(sys.platform == 'win32', 'native Windows required')
class NativeIdentityTests(unittest.TestCase):
    def test_native_child_identity_and_snapshot_changes(self):
        tracker = ProcessChanges(max_gap=30)
        baseline = inventory()
        self.assertEqual(tracker.observe(baseline).status, 'baseline')
        with subprocess.Popen([sys.executable, '-I', '-c',
                               'import sys; sys.stdin.buffer.read(1)'],
                               stdin=subprocess.PIPE, stdout=subprocess.DEVNULL,
                               stderr=subprocess.DEVNULL) as child:
            try:
                parent = inspect_identity(os.getpid())
                first = inspect_identity(child.pid)
                second = inspect_identity(child.pid)
                self.assertEqual(relation(first, second), 'same_observed_instance')
                self.assertEqual(relation(parent, first), 'different_pid')
                self.assertGreaterEqual(first.created_100ns, parent.created_100ns)
                self.assertIsNone(child.poll())
                observed = tracker.observe(inventory())
                self.assertEqual(observed.status, 'observed')
                self.assertTrue(any(x.pid == child.pid and x.parent_pid == os.getpid()
                                    for x in observed.appeared))
                print('NATIVE_PROCESS_INSTANCE=OK', flush=True)
            finally:
                child.stdin.close()
                child.wait(timeout=10)
            after = tracker.observe(inventory())
            self.assertEqual(after.status, 'observed')
            self.assertTrue(any(x.pid == child.pid for x in after.disappeared))
            print('NATIVE_PROCESS_SNAPSHOT_CHANGES=OK', flush=True)
