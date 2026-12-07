import json
import tempfile
import sys
import unittest
from pathlib import Path
from bastion.local_service import initialize, existing, verify_state, running
from bastion.local_tokens import token_operation
from bastion.local_admin import administer, components
from bastion.vault_maintenance import rekey
from bastion.token_binding import verify_binding
from bastion.credential_vault import open_credentials

PASSWORD=b'synthetic-v68-strong-passphrase'
NEW=b'synthetic-v68-new-passphrase'

@unittest.skipUnless(sys.platform=='linux','Linux local token history')
class TokenBindingTests(unittest.TestCase):
    def setUp(self):
        tmp=tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root=Path(tmp.name)/'state'
        initialize(self.root,password=PASSWORD)
        self.vault=self.root/'credentials.vault'

    def op(self,operation,actor='allowed'):
        return token_operation(self.root,PASSWORD,operation,actor)

    def test_renew_rejects_old_vault(self):
        old=self.vault.read_bytes()
        self.op('token-renew')
        new=self.vault.read_bytes()
        self.vault.write_bytes(old)
        with self.assertRaises(ValueError): verify_state(self.root,password=PASSWORD)
        with self.assertRaises(ValueError):
            with running(self.root,password=PASSWORD): self.fail('unexpected admission')
        self.vault.write_bytes(new)
        self.assertTrue(verify_state(self.root,password=PASSWORD)['verified'])

    def test_revocation_rejects_old_vault(self):
        old=self.vault.read_bytes()
        self.op('token-revoke')
        self.vault.write_bytes(old)
        with self.assertRaises(ValueError): self.op('token-show')
        with self.assertRaises(ValueError): self.op('token-renew')

    def test_binding_survives_other_admin_events(self):
        self.op('token-renew')
        old=self.vault.read_bytes()
        self.op('token-revoke','contained')
        current=self.vault.read_bytes()
        self.assertEqual(administer(self.root,PASSWORD,'contain','allowed',ttl=30)['status'],'protected')
        self.assertTrue(verify_state(self.root,password=PASSWORD)['verified'])
        self.vault.write_bytes(old)
        with self.assertRaises(ValueError): verify_state(self.root,password=PASSWORD)
        self.vault.write_bytes(current)
        self.assertTrue(verify_state(self.root,password=PASSWORD)['verified'])

    def test_rekey_does_not_change_binding(self):
        self.op('token-renew')
        rekey(self.root,PASSWORD,NEW)
        self.assertTrue(verify_state(self.root,password=NEW)['verified'])
        self.assertTrue(token_operation(self.root,NEW,'token-status','allowed')['active'])

    def test_binding_not_raw_token(self):
        self.op('token-renew')
        raw=json.loads(open_credentials(self.vault.read_bytes(),PASSWORD))
        for token in raw['tokens'].values():
            self.assertNotIn(token.encode(),(self.root/'admin-audit').read_bytes())
        keys,tokens,*_=existing(self.root,password=PASSWORD)
        journal,cp,_=components(self.root,keys)
        self.assertTrue(verify_binding(journal,cp,keys,tokens))

    def test_legacy_mutation_after_binding_refused(self):
        self.op('token-renew')
        keys,tokens,*_=existing(self.root,password=PASSWORD)
        journal,cp,_=components(self.root,keys)
        from types import SimpleNamespace
        from bastion.containment import Scope
        cmd=SimpleNamespace(operation='token-renew',scope=Scope('sample','allowed'))
        journal._record(cmd,'intent:'+('a'*64))
        journal._record(cmd,'result:'+('a'*64)+':renewed')
        with self.assertRaises(ValueError): verify_state(self.root,password=PASSWORD)

    def test_legacy_unbound_until_first_mutation(self):
        keys,tokens,*_=existing(self.root,password=PASSWORD)
        journal,cp,_=components(self.root,keys)
        self.assertFalse(verify_binding(journal,cp,keys,tokens))
        from types import SimpleNamespace
        from bastion.containment import Scope
        cmd=SimpleNamespace(operation='token-renew',scope=Scope('sample','allowed'))
        journal._record(cmd,'intent:'+('a'*64))
        journal._record(cmd,'result:'+('a'*64)+':renewed')
        self.assertTrue(verify_state(self.root,password=PASSWORD)['verified'])
        self.op('token-renew')
        keys,tokens,*_=existing(self.root,password=PASSWORD)
        journal,cp,_=components(self.root,keys)
        self.assertTrue(verify_binding(journal,cp,keys,tokens))

    def test_coordinated_rollback_limit(self):
        # Explicit negative guarantee: all three administrative stores + vault
        # rolled back together are not detected by this local design.
        names=('credentials.vault','admin-audit','admin-primary','admin-witness')
        old={name:(self.root/name).read_bytes() for name in names}
        self.op('token-renew')
        for name,data in old.items(): (self.root/name).write_bytes(data)
        self.assertTrue(verify_state(self.root,password=PASSWORD)['verified'])
