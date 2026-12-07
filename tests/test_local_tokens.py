import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from threading import Thread
from unittest.mock import patch
from bastion.local_service import initialize, existing, exercise, running, verify_state
from bastion.local_tokens import token_operation
from bastion.local_admin import administer
from bastion.credential_vault import open_credentials
from bastion.demo import request
from bastion import local_tokens

PASSWORD=b'synthetic-v67-strong-passphrase'

@unittest.skipUnless(sys.platform=='linux','Linux local credential lifecycle')
class TokenTests(unittest.TestCase):
    def setUp(self):
        tmp=tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root=Path(tmp.name)/'state'
        initialize(self.root,password=PASSWORD)

    def op(self,operation,actor='allowed'):
        return token_operation(self.root,PASSWORD,operation,actor)

    def raw(self):
        return json.loads(open_credentials((self.root/'credentials.vault').read_bytes(),PASSWORD))

    def decisions(self,*tokens):
        with running(self.root,password=PASSWORD) as (server,_,__,___,____):
            t=Thread(target=server.serve_forever,kwargs={'poll_interval':.02})
            t.start()
            try: return [request(server.server_port,token) for token in tokens]
            finally:
                server.shutdown()
                t.join(5)
                self.assertFalse(t.is_alive())

    def test_renew_invalidates_old_token(self):
        exercise(self.root,password=PASSWORD)
        old=self.raw()
        evidence={p.name:p.read_bytes() for p in self.root.iterdir() if not p.name.startswith(('credentials.','admin-'))}
        r=self.op('token-renew')
        new=self.raw()
        self.assertEqual(r,dict(actor='allowed',active=True,changed=True,audit_records=2))
        self.assertNotEqual(old['tokens']['allowed'],new['tokens']['allowed'])
        self.assertEqual(old['tokens']['contained'],new['tokens']['contained'])
        self.assertEqual({k:v for k,v in old.items() if k!='tokens'},{k:v for k,v in new.items() if k!='tokens'})
        self.assertEqual({p.name:p.read_bytes() for p in self.root.iterdir() if not p.name.startswith(('credentials.','admin-'))},evidence)
        self.assertEqual(self.decisions(old['tokens']['allowed'],new['tokens']['allowed']),[403,200])
        self.assertEqual(verify_state(self.root,password=PASSWORD)['records'],1)

    def test_revoke_and_restore_access(self):
        old=self.op('token-show')
        self.assertEqual(self.op('token-revoke')['audit_records'],2)
        self.assertFalse(self.op('token-status')['active'])
        with self.assertRaises(ValueError): self.op('token-show')
        self.assertEqual(self.decisions(old,None),[403,403])
        self.assertFalse(self.op('token-revoke')['changed'])
        self.assertEqual(self.op('token-renew')['audit_records'],4)
        self.assertEqual(self.decisions(old,self.op('token-show')),[403,200])

    def test_revocation_does_not_release_containment(self):
        before=administer(self.root,PASSWORD,'status','contained')['revision']
        self.op('token-revoke','contained')
        self.op('token-renew','contained')
        after=administer(self.root,PASSWORD,'status','contained')
        self.assertEqual((after['status'],after['revision']),('contained',before))
        self.assertEqual(self.decisions(self.op('token-show','contained')),[403])

    def test_wrong_password_no_change(self):
        before={p.name:p.read_bytes() for p in self.root.iterdir()}
        with self.assertRaises(ValueError):
            token_operation(self.root,b'wrong-synthetic-password','token-renew','allowed')
        self.assertEqual({p.name:p.read_bytes() for p in self.root.iterdir()},before)

    def test_failed_replace_blocks_restart(self):
        before=(self.root/'credentials.vault').read_bytes()
        with patch.object(local_tokens.os,'replace',side_effect=OSError('injected')):
            with self.assertRaises(OSError): self.op('token-renew')
        self.assertEqual((self.root/'credentials.vault').read_bytes(),before)
        self.assertTrue((self.root/'credentials.pending').exists())
        with self.assertRaises(ValueError): verify_state(self.root,password=PASSWORD)

    def test_audit_has_no_token_material(self):
        old=self.op('token-show')
        self.op('token-renew')
        new=self.op('token-show')
        data=(self.root/'admin-audit').read_bytes()
        self.assertNotIn(old.encode(),data)
        self.assertNotIn(new.encode(),data)
        self.assertNotIn(PASSWORD,data)

    def test_concurrent_service_rejected(self):
        with running(self.root,password=PASSWORD):
            with self.assertRaises(RuntimeError): self.op('token-revoke')

    def test_cli_no_secret_output_and_explicit_actor(self):
        def run(action,*args):
            return subprocess.run([sys.executable,'-W','error','-m','bastion.local_service',action,str(self.root),
                                   '--passphrase-stdin',*args],input=PASSWORD+b'\n',capture_output=True,timeout=30)
        old=self.op('token-show')
        self.assertEqual(run('token-renew').returncode,2)
        p=run('token-renew','--actor','allowed')
        self.assertEqual(p.returncode,0,p.stderr)
        self.assertNotIn(old.encode(),p.stdout+p.stderr)
        self.assertNotIn(self.op('token-show').encode(),p.stdout+p.stderr)
        self.assertEqual(run('token-show','--actor','allowed').returncode,2)
