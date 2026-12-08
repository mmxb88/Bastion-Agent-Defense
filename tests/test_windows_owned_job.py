"""Actual Windows Job Object limit and restoration, disposable worker only."""
import sys
import unittest
from bastion.windows_owned_job import owned_job_lab


class JobContractTests(unittest.TestCase):
    @unittest.skipIf(sys.platform=='win32','non-Windows refusal only')
    def test_non_windows_refused(self):
        with self.assertRaises(RuntimeError):
            with owned_job_lab():
                self.fail('native job opened on unsupported system')


@unittest.skipUnless(sys.platform=='win32','native Windows required')
class NativeOwnedJobTests(unittest.TestCase):
    def test_native_descendant_limit_and_restoration(self):
        with owned_job_lab() as job:
            worker=job._child
            self.assertEqual(job.probe(),'allowed')
            job.restrict(True)
            self.assertEqual(job.probe(),'denied')
            self.assertIsNone(worker.poll())
            print('NATIVE_JOB_DESCENDANT_DENIED=OK',flush=True)
            job.restrict(False)
            self.assertEqual(job.probe(),'allowed')
            self.assertIsNone(worker.poll())
            print('NATIVE_JOB_DESCENDANT_RESTORED=OK',flush=True)
        self.assertEqual(worker.returncode,0)
        self.assertIsNone(job._handle)
        print('NATIVE_JOB_OWNED_WORKER_CLEANUP=OK',flush=True)

    def test_invalid_limit_refused(self):
        with owned_job_lab() as job:
            with self.assertRaises(ValueError):
                job.restrict(1)
            self.assertEqual(job.probe(),'allowed')
