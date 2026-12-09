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


    def test_critical_classification_refuses_limit_mutation(self):
        import ctypes
        from unittest.mock import patch
        with owned_job_lab() as job:
            def critical(handle,output):
                self.assertEqual(handle,int(job._child._handle))
                ctypes.cast(output,ctypes.POINTER(job._bool)).contents.value=1
                return 1
            with patch.object(job,'_critical',side_effect=critical), patch.object(job,'_set',wraps=job._set) as mutate:
                with self.assertRaisesRegex(RuntimeError,'critical worker refused'):
                    job.restrict(True)
                mutate.assert_not_called()
            job._verify_limit(2)
            with self.assertRaises(RuntimeError):
                job.verify(False)

    def test_critical_query_failure_refuses_limit_mutation(self):
        from unittest.mock import patch
        with owned_job_lab() as job:
            with patch.object(job,'_critical',return_value=0), patch.object(job,'_set',wraps=job._set) as mutate:
                with self.assertRaises(OSError):
                    job.restrict(True)
                mutate.assert_not_called()
            job._verify_limit(2)
            self.assertTrue(job._fault)

    def test_retained_handle_identity_mismatch_refuses_mutation(self):
        from unittest.mock import patch
        with owned_job_lab() as job:
            with patch.object(job,'_get_pid',return_value=4), patch.object(job,'_set',wraps=job._set) as mutate:
                with self.assertRaisesRegex(RuntimeError,'protected or uncertain'):
                    job.restrict(True)
                mutate.assert_not_called()
            job._verify_limit(2)
            self.assertTrue(job._fault)
