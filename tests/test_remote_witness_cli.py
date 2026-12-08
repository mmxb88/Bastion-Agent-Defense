import datetime
import os
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch
from cryptography import x509
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.x509.oid import NameOID
from bastion.remote_witness_cli import open_store, main
from bastion.remote_witness_client import WitnessClient


@unittest.skipUnless(sys.platform == 'linux', 'Linux private witness profile')
class WitnessCLITests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name).resolve()
        self.client, self.signer, tls = [Ed25519PrivateKey.generate() for _ in range(3)]
        subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, 'localhost')])
        now = datetime.datetime.now(datetime.timezone.utc)
        cert = (x509.CertificateBuilder().subject_name(subject).issuer_name(subject)
                .public_key(tls.public_key()).serial_number(x509.random_serial_number())
                .not_valid_before(now - datetime.timedelta(minutes=1))
                .not_valid_after(now + datetime.timedelta(hours=1))
                .sign(tls, algorithm=None))
        files = {'client.pub': self.client.public_key().public_bytes_raw(),
                 'witness.key': self.signer.private_bytes_raw(),
                 'cert.pem': cert.public_bytes(serialization.Encoding.PEM),
                 'tls.key': tls.private_bytes(serialization.Encoding.PEM,
                       serialization.PrivateFormat.PKCS8, serialization.NoEncryption())}
        for name, raw in files.items():
            path = self.root / name
            path.write_bytes(raw)
            path.chmod(0o600)

    def open(self, **kwargs):
        return open_store(self.root, 'lab', 'admin', **kwargs)

    def test_explicit_init_and_persistence(self):
        store = self.open(initialize=True)
        def peer(store):
            return WitnessClient(instance='lab', stream='admin', client_key=self.client,
                                 witness_key=self.signer.public_key(), exchange=store.handle)
        zero, one = (0, bytes(32)), (1, b'a'*32)
        self.assertTrue(peer(store).advance(zero, one))
        self.assertEqual(peer(self.open()).read(), one)
        before = (self.root / 'witness.db').read_bytes()
        with self.assertRaises(ValueError):
            self.open(initialize=True)
        self.assertEqual((self.root / 'witness.db').read_bytes(), before)

    def test_missing_database_never_created(self):
        with self.assertRaises(ValueError):
            self.open()
        self.assertFalse((self.root / 'witness.db').exists())

    def test_widened_permission_and_hardlink_refused(self):
        path = self.root / 'witness.key'
        path.chmod(0o644)
        with self.assertRaises(ValueError):
            self.open(initialize=True)
        path.chmod(0o600)
        with tempfile.TemporaryDirectory() as tmp:
            os.link(path, Path(tmp) / 'alias')
            with self.assertRaises(ValueError):
                self.open(initialize=True)
        self.assertFalse((self.root / 'witness.db').exists())

    def test_unexpected_inventory_and_bad_tls_refused(self):
        extra = self.root / 'unexpected'
        extra.touch()
        with self.assertRaises(ValueError):
            self.open(initialize=True)
        extra.unlink()
        (self.root / 'cert.pem').write_bytes(b'invalid')
        with self.assertRaises(OSError):
            self.open(initialize=True)
        self.assertFalse((self.root / 'witness.db').exists())

    def test_serve_requires_existing_store(self):
        args = ['serve', str(self.root), '--instance', 'lab', '--stream', 'admin']
        with patch('bastion.remote_witness_cli.WitnessHTTPServer') as server:
            self.assertEqual(main(args), 2)
            server.assert_not_called()
            self.open(initialize=True)
            server.return_value.__enter__.return_value.serve_forever.side_effect = KeyboardInterrupt
            self.assertEqual(main(args), 0)
            self.assertEqual(server.call_args.kwargs['port'], 8443)
