import json
import subprocess
import sys
import unittest
from bastion.windows_owner import user_as_default_owner

@unittest.skipUnless(sys.platform=='win32','native Windows token')
class OwnerTests(unittest.TestCase):
    def test_isolated_owner_diagnostic(self):
        p=subprocess.run([sys.executable,'-W','error','-m','bastion.windows_owner'],capture_output=True,text=True,timeout=45)
        self.assertEqual(p.returncode,0,p.stderr)
        report=json.loads(p.stdout)
        self.assertTrue(all(report['owner_matches_current_identity'].values()))
        self.assertTrue(report['default_owner_restored'])
        self.assertTrue(report['rollback'])
        self.assertTrue(report['reopen'])
        self.assertEqual(report['persistent_service'],'unsupported')

    def test_restore_on_exception(self):
        # Run in a separate process; avoid modifying the test runner's token.
        source="from bastion.windows_owner import user_as_default_owner;\ntry:\n with user_as_default_owner() as before: raise ValueError('fixture')\nexcept ValueError: pass\nwith user_as_default_owner() as after: assert before == after"
        p=subprocess.run([sys.executable,'-I','-c',source],capture_output=True,text=True,timeout=20)
        self.assertEqual(p.returncode,0,p.stderr)
