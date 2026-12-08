import datetime
import http.client
import ssl
import tempfile
import threading
import unittest
from pathlib import Path
from cryptography import x509
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.x509.oid import NameOID
from bastion.remote_witness_client import WitnessClient, WitnessUnavailable
from bastion.remote_witness_protocol import fresh_request, sign_request, WitnessProtocolError
from bastion.remote_witness_https import HTTPSExchange, encode_request, PATH, MAX_MESSAGE
from bastion.remote_witness_store import WitnessStore
from bastion.remote_witness_server import WitnessHTTPServer

ZERO = (0, bytes(32))
ONE = (1, b'a' * 32)


class ServerTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        root = Path(tmp.name).resolve()
        self.db = root / 'witness.db'
        self.client = Ed25519PrivateKey.generate()
        self.signer = Ed25519PrivateKey.generate()
        key = Ed25519PrivateKey.generate()
        subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, 'localhost')])
        now = datetime.datetime.now(datetime.timezone.utc)
        cert = (x509.CertificateBuilder().subject_name(subject).issuer_name(subject)
                .public_key(key.public_key()).serial_number(x509.random_serial_number())
                .not_valid_before(now - datetime.timedelta(minutes=1))
                .not_valid_after(now + datetime.timedelta(hours=1))
                .add_extension(x509.SubjectAlternativeName([x509.DNSName('localhost')]), critical=False)
                .add_extension(x509.BasicConstraints(ca=True, path_length=0), critical=True)
                .sign(key, algorithm=None))
        self.cert, self.key = root / 'cert.pem', root / 'key.pem'
        self.cert.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
        self.key.write_bytes(key.private_bytes(serialization.Encoding.PEM,
                            serialization.PrivateFormat.PKCS8, serialization.NoEncryption()))
        self.store = self.open(initialize=True)
        self.server = None
        self.addCleanup(self.stop)

    def open(self, **kwargs):
        return WitnessStore(self.db, instance='lab', stream='admin',
                            client_key=self.client.public_key(), witness_key=self.signer, **kwargs)

    def start(self, **kwargs):
        self.server = WitnessHTTPServer(self.store, certfile=self.cert, keyfile=self.key, **kwargs)
        self.thread = threading.Thread(target=self.server.serve_forever, kwargs={'poll_interval': 0.02})
        self.thread.start()

    def stop(self):
        if self.server is not None:
            self.server.shutdown()
            self.thread.join(5)
            self.server.server_close()
            self.assertFalse(self.thread.is_alive())
            self.server = None

    def peer(self, client=None):
        return WitnessClient(instance='lab', stream='admin', client_key=client or self.client,
                             witness_key=self.signer.public_key(), exchange=HTTPSExchange(
                                 'localhost', port=self.server.server_port, cafile=self.cert))

    def post(self, body=b'{}', headers=None, path=PATH, method='POST'):
        ctx = ssl.create_default_context(cafile=self.cert)
        conn = http.client.HTTPSConnection('localhost', self.server.server_port, context=ctx, timeout=5)
        try:
            conn.request(method, path, body=body, headers=headers or {'Content-Type': 'application/json'})
            with conn.getresponse() as response:
                return response.status, response.read()
        finally:
            conn.close()

    def test_real_server_restart(self):
        self.start()
        self.assertEqual(self.server.server_address[0], '127.0.0.1')
        self.assertEqual(self.peer().read(), ZERO)
        self.assertTrue(self.peer().advance(ZERO, ONE))
        self.stop()
        self.store = self.open()
        self.start()
        self.assertEqual(self.peer().read(), ONE)
        self.assertFalse(self.peer().advance(ZERO, ONE))

    def test_wrong_key_no_mutation(self):
        self.start()
        before = self.db.read_bytes()
        with self.assertRaises(WitnessUnavailable):
            self.peer(Ed25519PrivateKey.generate()).advance(ZERO, ONE)
        self.assertEqual(self.db.read_bytes(), before)
        self.assertEqual(self.peer().read(), ZERO)

    def test_malformed_oversize_and_encoding(self):
        self.start()
        self.assertEqual(self.post(), (400, b''))
        self.assertEqual(self.post(b'x' * (MAX_MESSAGE + 1)), (413, b''))
        for headers in ({'Content-Type': 'text/plain'},
                        {'Content-Type': 'application/json', 'Content-Encoding': 'gzip'},
                        {'Content-Type': 'application/json', 'Transfer-Encoding': 'chunked'},
                        {'Content-Type': 'application/json', 'Expect': '100-continue'}):
            self.assertEqual(self.post(headers=headers), (400, b''))
        self.assertEqual(self.peer().read(), ZERO)

    def test_wrong_path_and_method(self):
        self.start()
        self.assertEqual(self.post(path='/other'), (404, b''))
        self.assertEqual(self.post(method='GET'), (501, b''))

    def test_quota_and_window(self):
        self.start(requests_per_minute=2)
        self.assertEqual(self.peer().read(), ZERO)
        self.assertEqual(self.post(), (400, b''))
        self.assertEqual(self.post(), (429, b''))
        # Advance only the synthetic idle fixture's clock-window origin.
        self.server._window -= 61
        self.assertEqual(self.peer().read(), ZERO)

    def test_unsigned_success_never_returned(self):
        self.start()
        self.db.unlink()
        request = fresh_request('lab', 'admin')
        self.assertEqual(self.post(encode_request(request, sign_request(request, self.client))), (503, b''))
        self.assertFalse(self.db.exists())

    def test_invalid_configuration(self):
        for options in ({'timeout': 0}, {'port': True}, {'requests_per_minute': 0}):
            with self.assertRaises(WitnessProtocolError):
                WitnessHTTPServer(self.store, certfile=self.cert, keyfile=self.key, **options)
