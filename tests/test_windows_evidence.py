import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from bastion.windows_evidence import locked
from bastion.windows_acl import _run,_WIDEN
from bastion.local_service import initialize

PASSWORD=b'synthetic-v77-long-passphrase'

@unittest.skipUnless(sys.platform=='win32','native Windows evidence lab')
class EvidenceTests(unittest.TestCase):
    def setUp(self):
        tmp=tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root=Path(tmp.name)/'state'

    def run_cli(self,action,password=PASSWORD):
        return subprocess.run([sys.executable,'-W','error','-m','bastion.windows_evidence',action,str(self.root),'--passphrase-stdin'],
                              input=password+b'\n',capture_output=True,timeout=90)

    def ok(self,action):
        p=self.run_cli(action)
        self.assertEqual(p.returncode,0,p.stderr)
        self.assertNotIn(PASSWORD,p.stdout+p.stderr)
        return json.loads(p.stdout)

    def test_persistent_process_roundtrip(self):
        self.assertEqual(self.ok('init')['records'],0)
        self.assertEqual(self.ok('append')['records'],1)
        self.assertEqual(self.ok('append')['records'],2)
        self.assertEqual(self.ok('verify')['records'],2)

    def test_wrong_password_and_reinit_no_changes(self):
        self.ok('init')
        before={p.name:p.read_bytes() for p in self.root.iterdir()}
        self.assertEqual(self.run_cli('append',b'wrong-synthetic-passphrase').returncode,2)
        self.assertEqual(self.run_cli('init').returncode,2)
        self.assertEqual({p.name:p.read_bytes() for p in self.root.iterdir()},before)

    def test_missing_and_rollback_witness(self):
        self.ok('init')
        w=self.root/'witness'
        old=w.read_bytes()
        self.ok('append')
        current=w.read_bytes()
        w.write_bytes(old)
        self.assertEqual(self.run_cli('verify').returncode,2)
        w.write_bytes(current)
        self.assertEqual(self.ok('verify')['records'],1)
        w.unlink()
        self.assertEqual(self.run_cli('verify').returncode,2)
        self.assertFalse(w.exists())

    def test_widened_permissions_refused(self):
        self.ok('init')
        _run(self.root/'journal',_WIDEN)
        self.assertEqual(self.run_cli('verify').returncode,2)

    def test_pending_sidecar_refused(self):
        self.ok('init')
        p=self.root/'journal-journal'
        p.write_bytes(b'synthetic pending sidecar')
        self.assertEqual(self.run_cli('verify').returncode,2)
        self.assertEqual(p.read_bytes(),b'synthetic pending sidecar')

    def test_cross_process_lock(self):
        self.ok('init')
        with locked(self.root):
            self.assertEqual(self.run_cli('append').returncode,2)
        self.assertEqual(self.ok('append')['records'],1)

    def test_general_service_still_refused(self):
        with self.assertRaises(RuntimeError):
            initialize(self.root,password=PASSWORD)
        self.assertFalse(self.root.exists())
