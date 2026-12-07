import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch
from bastion.local_service import initialize,verify_state,running,existing
from bastion.local_tokens import token_operation
from bastion.local_admin import administer,components
from bastion.vault_maintenance import rekey
from bastion.audit import AuditError

PASSWORD=b'synthetic-v69-strong-passphrase'
NEW=b'synthetic-v69-new-passphrase'

@unittest.skipUnless(sys.platform=='linux','Linux external checkpoint')
class ExternalTests(unittest.TestCase):
    def setUp(self):
        tmp=tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root=Path(tmp.name)/'state'
        self.out=Path(tmp.name)/'separate'
        self.out.mkdir(mode=0o700)
        self.ext=self.out/'checkpoint'
        initialize(self.root,password=PASSWORD,external_witness=self.ext)

    def verify(self,password=PASSWORD):
        return verify_state(self.root,password=password,external_witness=self.ext)

    def renew(self):
        return token_operation(self.root,PASSWORD,'token-renew','allowed',external_witness=self.ext)

    def test_coordinated_local_rollback_detected(self):
        old={p.name:p.read_bytes() for p in self.root.iterdir()}
        self.renew()
        for name,data in old.items(): (self.root/name).write_bytes(data)
        with self.assertRaises(AuditError): self.verify()
        with self.assertRaises(AuditError):
            with running(self.root,password=PASSWORD,external_witness=self.ext):
                self.fail('unexpected listener')

    def test_missing_option_or_file_refused(self):
        with self.assertRaises(ValueError): verify_state(self.root,password=PASSWORD)
        self.ext.unlink()
        with self.assertRaises(OSError): self.verify()
        self.assertFalse(self.ext.exists())

    def test_wrong_external_checkpoint_refused(self):
        other=self.out/'other'
        other.write_bytes(self.ext.read_bytes())
        other.chmod(0o600)
        self.renew()
        with self.assertRaises(AuditError):
            verify_state(self.root,password=PASSWORD,external_witness=other)

    def test_normal_updates_and_rekey(self):
        self.assertTrue(self.verify()['verified'])
        self.assertEqual(self.renew()['audit_records'],2)
        r=administer(self.root,PASSWORD,'contain','allowed',ttl=30,external_witness=self.ext)
        self.assertEqual(r['audit_records'],4)
        rekey(self.root,PASSWORD,NEW,external_witness=self.ext)
        self.assertTrue(self.verify(NEW)['verified'])

    def test_path_inside_state_refused(self):
        with self.assertRaises(ValueError):
            verify_state(self.root,password=PASSWORD,external_witness=self.root/'admin-witness')

    def test_partial_external_first_advance_blocks(self):
        keys,*_=existing(self.root,password=PASSWORD,external_witness=self.ext)
        _,cp,_=components(self.root,keys,external_witness=self.ext)
        from bastion.checkpoint_store import ZERO
        with patch.object(cp._local,'advance',return_value=False):
            with self.assertRaises(AuditError): cp.advance((0,ZERO),(1,b'x'*32))
        with self.assertRaises(AuditError): self.verify()

    def test_cli_requires_external_option(self):
        def call(*extra):
            return subprocess.run([sys.executable,'-W','error','-m','bastion.local_service','verify',str(self.root),
                                   '--passphrase-stdin',*extra],input=PASSWORD+b'\n',capture_output=True,timeout=30)
        self.assertEqual(call().returncode,2)
        p=call('--external-witness',str(self.ext))
        self.assertEqual(p.returncode,0,p.stderr)
        self.assertTrue(json.loads(p.stdout)['verified'])

    def test_unprovisioned_state_cannot_silently_adopt(self):
        other=self.root.parent/'old'
        initialize(other,password=PASSWORD)
        with self.assertRaises(ValueError):
            verify_state(other,password=PASSWORD,external_witness=self.ext)

    def test_external_rollback_limit(self):
        old={p.name:p.read_bytes() for p in self.root.iterdir()}
        ext=self.ext.read_bytes()
        self.renew()
        for name,data in old.items(): (self.root/name).write_bytes(data)
        self.ext.write_bytes(ext)
        self.assertTrue(self.verify()['verified'])
