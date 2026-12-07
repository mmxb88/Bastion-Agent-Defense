import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from bastion.credential_vault import seal_credentials, open_credentials, MAX_ENVELOPE, MAGIC

PASSWORD=b'synthetic-v64-long-passphrase'
WRONG=b'wrong-synthetic-passphrase'


class VaultCodecTests(unittest.TestCase):
    def test_roundtrip_and_randomness(self):
        data=b'private-credential-fixture'
        a=seal_credentials(data,PASSWORD)
        b=seal_credentials(data,PASSWORD)
        self.assertNotEqual(a,b)
        self.assertNotIn(data,a)
        self.assertEqual(open_credentials(a,PASSWORD),data)

    def test_wrong_password_and_mutation(self):
        a=seal_credentials(b'fixture',PASSWORD)
        with self.assertRaises(ValueError): open_credentials(a,WRONG)
        for i in (0,len(MAGIC),len(MAGIC)+16,len(a)-1):
            altered=bytearray(a)
            altered[i]^=1
            with self.assertRaises(ValueError): open_credentials(bytes(altered),PASSWORD)

    def test_bounds_and_no_fallback(self):
        for data in (b'',b'x'*(MAX_ENVELOPE+1),b'{"keys":{}}'):
            with self.assertRaises(ValueError): open_credentials(data,PASSWORD)
        with self.assertRaises(ValueError): seal_credentials(b'x',b'short')


@unittest.skipUnless(sys.platform=='linux','Linux local service')
class EncryptedLocalTests(unittest.TestCase):
    def setUp(self):
        tmp=tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root=Path(tmp.name)/'state'

    def run_cli(self,action,password=PASSWORD,legacy=False):
        mode='--legacy-plaintext' if legacy else '--passphrase-stdin'
        return subprocess.run([sys.executable,'-W','error','-m','bastion.local_service',
                               action,str(self.root),mode],input=password+b'\n',
                              capture_output=True,timeout=30)

    def ok(self,action,**kw):
        p=self.run_cli(action,**kw)
        self.assertEqual(p.returncode,0,p.stderr)
        self.assertNotIn(PASSWORD,p.stdout+p.stderr)
        return json.loads(p.stdout)

    def test_encrypted_restart(self):
        self.assertEqual(self.ok('init')['credential_mode'],'encrypted')
        p=self.root/'credentials.vault'
        self.assertTrue(p.read_bytes().startswith(MAGIC))
        self.assertFalse((self.root/'credentials.json').exists())
        self.assertEqual(p.stat().st_mode&0o777,0o600)
        first=self.ok('exercise')
        self.assertEqual(first['records'],1)
        second=self.ok('exercise')
        self.assertEqual(second['records'],2)
        self.assertGreaterEqual(second['restored'],1)
        self.assertEqual(self.ok('verify')['records'],2)

    def test_wrong_password_no_state_change(self):
        self.ok('init')
        before={p.name:p.read_bytes() for p in self.root.iterdir()}
        self.assertEqual(self.run_cli('exercise',WRONG).returncode,2)
        self.assertEqual({p.name:p.read_bytes() for p in self.root.iterdir()},before)

    def test_no_legacy_downgrade(self):
        self.ok('init')
        self.assertEqual(self.run_cli('verify',legacy=True).returncode,2)
        self.assertFalse((self.root/'credentials.json').exists())

    def test_legacy_requires_explicit_mode(self):
        self.ok('init',legacy=True)
        self.assertEqual(self.run_cli('verify').returncode,2)
        self.assertTrue(self.ok('verify',legacy=True)['verified'])

    def test_modified_vault_refuses(self):
        self.ok('init')
        p=self.root/'credentials.vault'
        data=bytearray(p.read_bytes())
        data[-1]^=1
        p.write_bytes(data)
        self.assertEqual(self.run_cli('verify').returncode,2)
        self.assertEqual(p.read_bytes(),data)

    def test_ambiguous_files_refused(self):
        self.ok('init')
        p=self.root/'credentials.json'
        p.write_bytes(b'{}')
        os.chmod(p,0o600)
        self.assertEqual(self.run_cli('verify').returncode,2)
        self.assertEqual(self.run_cli('verify',legacy=True).returncode,2)

    def test_short_password_no_provision(self):
        self.assertEqual(self.run_cli('init',b'short').returncode,2)
        self.assertFalse(self.root.exists())
