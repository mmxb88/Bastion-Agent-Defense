"""Endpoint key protection; native crypto tests use disposable synthetic keys."""
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch
from bastion import windows_endpoint_keys as keys
from bastion import windows_service_secret as secret

SID='S-1-5-80-1-2-3-4-5'
NAME='BastionLab'
ASSET='lab'
KEYS=keys.EndpointKeys(*(bytes([i])*32 for i in range(1,5)))


class EndpointKeyContracts(unittest.TestCase):
    def test_independent_keys_and_hidden_repr(self):
        with self.assertRaises(ValueError):
            keys.EndpointKeys(b'a'*32,b'a'*32,b'b'*32,b'c'*32)
        with self.assertRaises(ValueError):
            keys.EndpointKeys(b'a'*31,b'b'*32,b'c'*32,b'd'*32)
        self.assertEqual(repr(KEYS),'EndpointKeys()')

    def test_binding_is_separate_from_existing_credentials(self):
        bound=keys._binding(SID,NAME,ASSET)
        self.assertNotEqual(bound,secret._entropy(SID,NAME))
        self.assertNotEqual(bound,keys._binding(SID,'OtherLab',ASSET))
        self.assertNotEqual(bound,keys._binding(SID,NAME,'other'))
        self.assertNotEqual(bound,keys._binding(SID+'6',NAME,ASSET))

    def test_wrong_envelope_rejected(self):
        with patch.object(keys,'_crypt',return_value=b'x'*128):
            with self.assertRaises(ValueError):
                keys._unprotect(b'fixture',SID,NAME,ASSET)

    def test_duplicate_unprotected_keys_rejected(self):
        with patch.object(keys,'_crypt',return_value=keys._MAGIC+b'a'*128):
            with self.assertRaises(ValueError):
                keys._unprotect(b'fixture',SID,NAME,ASSET)

    def test_oversized_blob_refused_before_decryption(self):
        with patch.object(keys,'_crypt') as crypt:
            for raw in (b'',b'a'*(secret.MAX_BLOB+1),'fixture'):
                with self.assertRaises(ValueError):
                    keys._unprotect(raw,SID,NAME,ASSET)
            crypt.assert_not_called()

    def test_wrong_identity_does_not_generate_or_load(self):
        with patch.object(keys,'_require_service_identity',side_effect=RuntimeError('identity refused')):
            with patch.object(keys,'_crypt') as crypt:
                with patch.object(keys,'token_bytes') as generate:
                    with self.assertRaises(RuntimeError):
                        keys.provision('ignored',SID,NAME,ASSET)
                    with self.assertRaises(RuntimeError):
                        keys.load('ignored',SID,NAME,ASSET)
                    generate.assert_not_called()
                crypt.assert_not_called()

    def test_existing_root_never_reprovisioned(self):
        with tempfile.TemporaryDirectory() as tmp:
            root=Path(tmp).resolve()
            with patch.object(keys,'_require_service_identity'):
                with patch.object(keys,'token_bytes') as generate:
                    with self.assertRaises(ValueError):
                        keys.provision(root,SID,NAME,ASSET)
                    generate.assert_not_called()

    def test_missing_root_never_created_by_load(self):
        with tempfile.TemporaryDirectory() as tmp:
            root=Path(tmp).resolve()/'missing'
            with patch.object(keys,'_require_service_identity'):
                with self.assertRaises(FileNotFoundError):
                    keys.load(root,SID,NAME,ASSET)
            self.assertFalse(root.exists())


@unittest.skipUnless(sys.platform=='win32','native DPAPI required')
class NativeEndpointKeyTests(unittest.TestCase):
    def test_native_roundtrip_and_binding_refusal(self):
        from bastion.windows_storage import current_sid
        sid=current_sid()
        blob=keys._protect(KEYS,sid,NAME,ASSET)
        for value in (KEYS.audit,KEYS.primary,KEYS.witness,KEYS.telemetry):
            self.assertNotIn(value,blob)
        self.assertEqual(keys._unprotect(blob,sid,NAME,ASSET),KEYS)
        for name,asset in (('OtherLab',ASSET),(NAME,'other')):
            with self.assertRaises((ValueError,OSError)):
                keys._unprotect(blob,sid,name,asset)
        with self.assertRaises((ValueError,OSError)):
            keys._unprotect(blob[:8],sid,NAME,ASSET)
        print('ENDPOINT_NATIVE_DPAPI=OK',flush=True)
