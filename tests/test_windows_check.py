import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from bastion.windows_check import lock_diagnostic
from bastion.local_service import initialize

@unittest.skipUnless(sys.platform=='win32' and os.name=='nt','native Windows only')
class WindowsTests(unittest.TestCase):
    def test_real_child_lock(self):
        self.assertEqual(lock_diagnostic(),dict(concurrent_child='refused',
                         after_release='acquired',scope='temporary-byte-range'))

    def test_diagnostic_end_to_end(self):
        p=subprocess.run([sys.executable,'-W','error','-m','bastion.windows_check'],
                         capture_output=True,text=True,timeout=30)
        self.assertEqual(p.returncode,0,p.stderr)
        r=json.loads(p.stdout)
        self.assertEqual(r['platform'],'win32')
        self.assertEqual(r['demo']['http'],dict(allowed=200,contained=403,unauthenticated=403,spoofed=403))
        self.assertTrue(r['demo']['clean_shutdown'])
        self.assertTrue(r['demo']['checkpoints_match'])
        self.assertEqual(r['demo']['encrypted_records'],1)
        self.assertFalse(r['acl_qualified'])
        self.assertEqual(r['persistent_service'],'unsupported')

    def test_persistent_provisioning_stays_disabled(self):
        with tempfile.TemporaryDirectory() as tmp:
            root=Path(tmp)/'state'
            with self.assertRaises(RuntimeError):
                initialize(root,password=b'synthetic-v73-long-passphrase')
            self.assertFalse(root.exists())
