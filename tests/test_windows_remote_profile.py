"""Explicit remote host profile and native DPAPI/TLS proof, synthetic fixtures."""
import datetime
import secrets
import sys
import tempfile
import threading
import unittest
from pathlib import Path
from unittest.mock import patch
from cryptography import x509
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.x509.oid import NameOID
from bastion import windows_remote_host as host
from bastion import windows_remote_profile as profile


class RemoteHostTests(unittest.TestCase):
    def test_explicit_remote_profile_only(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp).resolve()
            state, secret, witness = [root / name for name in ('state', 'secret', 'witness')]
            for path in (state, secret, witness):
                path.mkdir()
            with patch.object(host, 'load') as load, patch.object(host, 'provider') as provider, \
                    patch.object(host, 'run_core_scm_remote', return_value=0) as scm:
                pin = 'a' * 64
                self.assertEqual(host.run('Lab', state, secret, 'sid', witness, 'localhost', 443, pin), 0)
                load.assert_called_once_with(witness, 'sid', 'Lab', host='localhost', port=443,
                                             witness_pin=pin)
                provider.assert_called_once_with(secret, 'sid', 'Lab')
                scm.assert_called_once_with('Lab', state, 'sid', provider.return_value, load.return_value)

    def test_invalid_profile_no_scm(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp).resolve()
            state, secret = root / 'state', root / 'secret'
            state.mkdir()
            secret.mkdir()
            nested = state / 'witness'
            nested.mkdir()
            with patch.object(host, 'run_core_scm_remote') as scm, patch.object(host, 'load') as load:
                for path in (state, nested, Path('relative')):
                    with self.assertRaises(ValueError):
                        host.run('Lab', state, secret, 'sid', path, 'localhost', 443, 'a'*64)
                load.assert_not_called()
                with self.assertRaises(FileNotFoundError):
                    host.run('Lab', state, secret, 'sid', root/'missing', 'localhost', 443, 'a'*64)
                distinct = root / 'witness'
                distinct.mkdir()
                load.side_effect = ValueError('invalid protected profile')
                with self.assertRaises(ValueError):
                    host.run('Lab', state, secret, 'sid', distinct, 'localhost', 443, 'a'*64)
                scm.assert_not_called()

    def test_invalid_pin(self):
        for value in (None, '', 'A'*64, 'g'*64, 'a'*63):
            with self.assertRaises(ValueError):
                profile._pin(value)


@unittest.skipUnless(sys.platform == 'win32', 'native Windows required')
class NativeRemoteProfileTests(unittest.TestCase):
    def test_dpapi_profile_and_real_tls(self):
        from bastion.windows_owner import user_as_default_owner
        from bastion.windows_storage import current_sid
        from bastion.windows_service_secret import protect
        from bastion.remote_witness_server import WitnessHTTPServer
        from bastion.remote_witness_store import WitnessStore
        from bastion.remote_witness_client import WitnessUnavailable
        from bastion.demo import INSTANCE
        from bastion.local_admin import STREAM

        sid, name = current_sid(), 'BastionV82ProfileLab'
        seed = secrets.token_bytes(32)
        client = Ed25519PrivateKey.from_private_bytes(seed)
        signer, tls_key = Ed25519PrivateKey.generate(), Ed25519PrivateKey.generate()
        pin = signer.public_key().public_bytes_raw().hex()
        subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, 'localhost')])
        now = datetime.datetime.now(datetime.timezone.utc)
        cert = (x509.CertificateBuilder().subject_name(subject).issuer_name(subject)
                .public_key(tls_key.public_key()).serial_number(x509.random_serial_number())
                .not_valid_before(now - datetime.timedelta(minutes=1))
                .not_valid_after(now + datetime.timedelta(hours=1))
                .add_extension(x509.SubjectAlternativeName([x509.DNSName('localhost')]), critical=False)
                .add_extension(x509.BasicConstraints(ca=True, path_length=0), critical=True)
                .sign(tls_key, algorithm=None))
        pem = cert.public_bytes(serialization.Encoding.PEM)
        with tempfile.TemporaryDirectory(prefix='bastion-v82-profile-') as tmp:
            root = Path(tmp).resolve()
            directory, certfile, keyfile = root/'profile', root/'cert.pem', root/'tls.pem'
            certfile.write_bytes(pem)
            keyfile.write_bytes(tls_key.private_bytes(serialization.Encoding.PEM,
                           serialization.PrivateFormat.PKCS8, serialization.NoEncryption()))
            store = WitnessStore(root/'remote.db', instance=INSTANCE, stream=STREAM,
                client_key=client.public_key(), witness_key=signer, initialize=True)
            with user_as_default_owner():
                profile.provision(directory, sid, name, seed, pem)
                blob = (directory/'client.dpapi').read_bytes()
                self.assertNotIn(seed, blob)
                self.assertEqual(profile._unprotect(blob, sid, name).public_key().public_bytes_raw(),
                                 client.public_key().public_bytes_raw())
                for wrong in (protect(seed, sid, name),):
                    with self.assertRaises((ValueError, OSError)):
                        profile._unprotect(wrong, sid, name)
                with self.assertRaises((ValueError, OSError)):
                    profile._unprotect(blob, sid, 'OtherV82Lab')
                with self.assertRaises(OSError):
                    profile.provision(directory, sid, name, seed, pem)
                with WitnessHTTPServer(store, certfile=certfile, keyfile=keyfile) as server:
                    thread = threading.Thread(target=server.serve_forever, kwargs={'poll_interval': .02})
                    thread.start()
                    try:
                        def load(key=pin):
                            return profile.load(directory, sid, name, host='localhost',
                                                port=server.server_port, witness_pin=key)
                        peer = load()
                        zero, one = (0, bytes(32)), (1, b'a'*32)
                        self.assertEqual(peer.read(), zero)
                        self.assertTrue(peer.advance(zero, one))
                        self.assertEqual(load().read(), one)
                        wrong_pin = Ed25519PrivateKey.generate().public_key().public_bytes_raw().hex()
                        with self.assertRaises(WitnessUnavailable):
                            load(wrong_pin).read()
                        before = {p.name: p.read_bytes() for p in directory.iterdir()}
                        with self.assertRaises(ValueError):
                            profile.load(directory, sid, name, host='localhost',
                                         port=server.server_port, witness_pin='bad')
                        self.assertEqual({p.name: p.read_bytes() for p in directory.iterdir()}, before)
                    finally:
                        server.shutdown()
                        thread.join(5)
                        self.assertFalse(thread.is_alive())
