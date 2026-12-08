"""Native read-only process inventory; synthetic child only."""
import os
import subprocess
import sys
import unittest

from bastion.windows_process_sensor import ProcessSample, inventory


class SampleTests(unittest.TestCase):
    def test_validation(self):
        self.assertEqual(ProcessSample(1, 0, 'sample.exe').pid, 1)
        for args in ((True,0,'x'), (1,-1,'x'), (2**32,0,'x'),
                     (1,0,''), (1,0,'a'*260), (1,0,'a/b'),
                     (1,0,'a\\b'), (1,0,'a\n')):
            with self.assertRaises(ValueError):
                ProcessSample(*args)

    def test_capacity_bounds(self):
        for value in (False,0,8193,1.5):
            with self.assertRaises(ValueError):
                inventory(capacity=value)


@unittest.skipUnless(sys.platform == 'win32', 'native Windows required')
class NativeInventoryTests(unittest.TestCase):
    def test_real_child_and_parent(self):
        # Child waits on stdin; no inspection of unrelated process contents.
        with subprocess.Popen([sys.executable, '-I', '-c',
                               'import sys; sys.stdin.buffer.read(1)'],
                               stdin=subprocess.PIPE, stdout=subprocess.DEVNULL,
                               stderr=subprocess.DEVNULL) as child:
            try:
                entries = inventory()
                by_pid = {e.pid:e for e in entries}
                self.assertEqual(len(by_pid), len(entries))
                self.assertEqual(tuple(by_pid), tuple(sorted(by_pid)))
                self.assertIn(os.getpid(), by_pid)
                self.assertIn(child.pid, by_pid)
                self.assertEqual(by_pid[child.pid].parent_pid, os.getpid())
                self.assertTrue(by_pid[child.pid].image.lower().endswith('.exe'))
                self.assertIsNone(child.poll())
                print('NATIVE_PROCESS_PARENT=OK', flush=True)
                with self.assertRaises(RuntimeError):
                    inventory(capacity=1)
                print('NATIVE_PROCESS_OVERFLOW_REFUSED=OK', flush=True)
            finally:
                child.stdin.close()
                child.wait(timeout=10)
