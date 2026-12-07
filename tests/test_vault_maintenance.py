import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch
from bastion.credential_vault import open_credentials,seal_credentials
from bastion.local_service import initialize,exercise,verify_state
from bastion.vault_maintenance import migrate,rekey
from bastion import vault_maintenance as m

OLD=b'synthetic-old-v65-passphrase'
NEW=b'synthetic-new-v65-passphrase'
WRONG=b'synthetic-wrong-v65-passphrase'

@unittest.skipUnless(sys.platform=='linux','Linux local maintenance')
class MaintenanceTests(unittest.TestCase):
    def setUp(self):
        tmp=tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root=Path(tmp.name)/'state'

    def evidence(self):
        return {p.name:p.read_bytes() for p in self.root.iterdir() if not p.name.startswith('credentials.')}

    def legacy(self):
        initialize(self.root,legacy=True)
        exercise(self.root,legacy=True)
        return (self.root/'credentials.json').read_bytes()

    def encrypted(self):
        initialize(self.root,password=OLD)
        exercise(self.root,password=OLD)
        return open_credentials((self.root/'credentials.vault').read_bytes(),OLD)

    def test_migrate_exact_payload_and_evidence(self):
        plain=self.legacy()
        before=self.evidence()
        self.assertTrue(migrate(self.root,NEW)['migrated'])
        self.assertFalse((self.root/'credentials.json').exists())
        self.assertEqual(open_credentials((self.root/'credentials.vault').read_bytes(),NEW),plain)
        self.assertEqual(self.evidence(),before)
        self.assertEqual(verify_state(self.root,password=NEW)['records'],1)

    def test_rekey_exact_payload_and_evidence(self):
        plain=self.encrypted()
        before=self.evidence()
        self.assertTrue(rekey(self.root,OLD,NEW)['rekeyed'])
        self.assertEqual(open_credentials((self.root/'credentials.vault').read_bytes(),NEW),plain)
        self.assertEqual(self.evidence(),before)
        with self.assertRaises(ValueError): verify_state(self.root,password=OLD)
        self.assertEqual(verify_state(self.root,password=NEW)['records'],1)

    def test_wrong_old_passphrase_no_write(self):
        self.encrypted()
        before={p.name:p.read_bytes() for p in self.root.iterdir()}
        with self.assertRaises(ValueError): rekey(self.root,WRONG,NEW)
        self.assertEqual({p.name:p.read_bytes() for p in self.root.iterdir()},before)

    def test_migrate_interrupted_before_replace(self):
        self.legacy()
        with patch.object(m.os,'replace',side_effect=OSError('injected')):
            with self.assertRaises(OSError): migrate(self.root,NEW)
        self.assertTrue((self.root/'credentials.pending').exists())
        with self.assertRaises(ValueError): verify_state(self.root,legacy=True)
        self.assertTrue(migrate(self.root,NEW)['migrated'])
        self.assertEqual(verify_state(self.root,password=NEW)['records'],1)

    def test_migrate_interrupted_before_unlink(self):
        self.legacy()
        with patch.object(Path,'unlink',side_effect=OSError('injected')):
            with self.assertRaises(OSError): migrate(self.root,NEW)
        self.assertTrue((self.root/'credentials.json').exists())
        self.assertTrue((self.root/'credentials.vault').exists())
        with self.assertRaises(ValueError): migrate(self.root,WRONG)
        self.assertTrue(migrate(self.root,NEW)['migrated'])
        self.assertEqual(verify_state(self.root,password=NEW)['records'],1)

    def test_rekey_interrupted_before_replace(self):
        plain=self.encrypted()
        with patch.object(m.os,'replace',side_effect=OSError('injected')):
            with self.assertRaises(OSError): rekey(self.root,OLD,NEW)
        with self.assertRaises(ValueError): verify_state(self.root,password=OLD)
        self.assertTrue(rekey(self.root,OLD,NEW)['rekeyed'])
        self.assertEqual(open_credentials((self.root/'credentials.vault').read_bytes(),NEW),plain)

    def test_mismatch_pending_refused(self):
        self.legacy()
        p=self.root/'credentials.pending'
        p.write_bytes(seal_credentials(b'other',NEW))
        os.chmod(p,0o600)
        before={f.name:f.read_bytes() for f in self.root.iterdir()}
        with self.assertRaises(ValueError): migrate(self.root,NEW)
        self.assertEqual({f.name:f.read_bytes() for f in self.root.iterdir()},before)

    def test_cli_migrate_and_rekey(self):
        self.legacy()
        def call(cmd,data):
            p=subprocess.run([sys.executable,'-W','error','-m','bastion.local_service',cmd,str(self.root),'--passphrase-stdin'],
                             input=data,capture_output=True,timeout=30)
            self.assertEqual(p.returncode,0,p.stderr)
            self.assertNotIn(OLD,p.stdout+p.stderr)
            self.assertNotIn(NEW,p.stdout+p.stderr)
            return json.loads(p.stdout)
        self.assertTrue(call('migrate',OLD+b'\n')['migrated'])
        self.assertTrue(call('rekey',OLD+b'\n'+NEW+b'\n')['rekeyed'])
        self.assertEqual(call('verify',NEW+b'\n')['records'],1)

    def test_same_passphrase_refused(self):
        self.encrypted()
        with self.assertRaises(ValueError): rekey(self.root,OLD,OLD)
