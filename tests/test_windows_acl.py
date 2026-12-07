import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from bastion.windows_acl import diagnostic,check_private,_protect,_run,_WIDEN
from bastion.local_service import initialize

@unittest.skipUnless(sys.platform=='win32','native Windows ACLs required')
class WindowsAclTests(unittest.TestCase):
    def test_native_diagnostic(self):
        result=diagnostic()
        self.assertTrue(result['owner_and_system_only'])
        self.assertTrue(result['protected_dacl'])
        for name in ('widened_acl','inheritance','hardlink','junction'):
            self.assertEqual(result[name],'refused')

    def test_refuse_widened_directory(self):
        with tempfile.TemporaryDirectory() as tmp:
            p=Path(tmp)/'private'
            p.mkdir()
            _protect(p,directory=True)
            _run(p,_WIDEN)
            with self.assertRaises(ValueError):
                check_private(p,directory=True)

    def test_missing_file_not_created(self):
        with tempfile.TemporaryDirectory() as tmp:
            p=Path(tmp)/'missing'
            with self.assertRaises(FileNotFoundError): check_private(p)
            self.assertFalse(p.exists())

    def test_persistent_service_still_refused(self):
        with tempfile.TemporaryDirectory() as tmp:
            p=Path(tmp)/'state'
            with self.assertRaises(RuntimeError):
                initialize(p,password=b'synthetic-v74-long-passphrase')
            self.assertFalse(p.exists())
