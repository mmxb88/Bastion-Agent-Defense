import sys
import unittest
from unittest.mock import patch
from bastion import windows_service_secret as secret

SID = 'S-1-5-21-123-456-789-1001'
PASSWORD = b'synthetic-service-password'


class SecretContractTests(unittest.TestCase):
    def test_entropy_binds_identity_and_service(self):
        a = secret._entropy(SID, 'BastionLab')
        self.assertNotEqual(a, secret._entropy(SID, 'OtherLab'))
        self.assertNotEqual(a, secret._entropy(SID + '2', 'BastionLab'))

    def test_shared_system_identities_refused(self):
        for sid in ('S-1-5-18', 'S-1-5-19', 'S-1-5-20'):
            with self.assertRaises(ValueError):
                secret._entropy(sid, 'BastionLab')

    def test_invalid_input_refused_before_native_call(self):
        with patch.object(secret, '_crypt', side_effect=AssertionError('unexpected native call')):
            for value in (b'', b'x' * 1025, 'plaintext'):
                with self.assertRaises(ValueError):
                    secret.protect(value, SID, 'BastionLab')
            for value in (b'', b'x' * (secret.MAX_BLOB + 1), 'plaintext'):
                with self.assertRaises(ValueError):
                    secret.unprotect(value, SID, 'BastionLab')
            for name in ('', '../bad', 'x' * 81):
                with self.assertRaises(ValueError):
                    secret.protect(PASSWORD, SID, name)

    def test_wrong_envelope_refused(self):
        with patch.object(secret, '_crypt', return_value=b'bad envelope'):
            with self.assertRaises(ValueError):
                secret.unprotect(b'fixture', SID, 'BastionLab')

    @unittest.skipIf(sys.platform == 'win32', 'non-Windows refusal only')
    def test_non_windows_refusal(self):
        with self.assertRaises(RuntimeError):
            secret.protect(PASSWORD, SID, 'BastionLab')


@unittest.skipUnless(sys.platform == 'win32', 'native DPAPI required')
class NativeDpapiTests(unittest.TestCase):
    def test_round_trip_and_wrong_binding(self):
        from bastion.windows_storage import current_sid
        sid = current_sid()
        data = secret.protect(PASSWORD, sid, 'BastionLab')
        self.assertNotIn(PASSWORD, data)
        self.assertEqual(secret.unprotect(data, sid, 'BastionLab'), PASSWORD)
        with self.assertRaises((OSError, ValueError)):
            secret.unprotect(data, sid, 'OtherLab')
        with self.assertRaises((OSError, ValueError)):
            secret.unprotect(data[:8], sid, 'BastionLab')


if __name__ == '__main__':
    unittest.main()
