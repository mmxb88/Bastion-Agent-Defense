import datetime
import ssl
import tempfile
import threading
import unittest
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path
from cryptography import x509
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.x509.oid import NameOID
from bastion.remote_witness_client import WitnessClient, WitnessUnavailable
from bastion.remote_witness_protocol import fresh_request, sign_request, WitnessProtocolError
from bastion.remote_witness_store import WitnessStore
from bastion.remote_witness_https import (
    HTTPSExchange, encode_request, decode_request, encode_response, MAX_MESSAGE, PATH,
)

ZERO = (0, bytes(32))
ONE = (1, b'a' * 32)


class HTTPSWitnessTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        root = Path(tmp.name).resolve()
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
        self.ca = root / 'cert.pem'
        self.ca.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
        private = root / 'key.pem'
        private.write_bytes(key.private_bytes(serialization.Encoding.PEM,
                            serialization.PrivateFormat.PKCS8, serialization.NoEncryption()))
        self.store = WitnessStore(root / 'db', instance='lab', stream='admin',
                                  client_key=self.client.public_key(), witness_key=self.signer,
                                  initialize=True)
        self.mode = 'normal'
        owner = self

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, *args):
                pass

            def do_POST(self):
                if self.path != PATH:
                    self.send_error(404)
                    return
                if owner.mode == 'redirect':
                    self.send_response(302)
                    self.send_header('Location', 'https://localhost/other')
                    self.end_headers()
                    return
                if owner.mode == 'oversize':
                    self.send_response(200)
                    self.send_header('Content-Type', 'application/json')
                    self.send_header('Content-Length', str(MAX_MESSAGE + 1))
                    self.end_headers()
                    return
                request, signature = decode_request(self.rfile.read(int(self.headers['Content-Length'])))
                response, signature = owner.store.handle(request, signature)
                body = encode_response(request, response, signature)
                self.send_response(200)
                self.send_header('Content-Type', 'application/json')
                self.send_header('Content-Length', str(len(body)))
                self.end_headers()
                self.wfile.write(body)

        server = HTTPServer(('127.0.0.1', 0), Handler)
        self.addCleanup(server.server_close)
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.minimum_version = ssl.TLSVersion.TLSv1_2
        ctx.load_cert_chain(self.ca, private)
        server.socket = ctx.wrap_socket(server.socket, server_side=True)
        self.port = server.server_port
        thread = threading.Thread(target=server.serve_forever, kwargs={'poll_interval': 0.02})
        thread.start()
        self.addCleanup(thread.join, 5)
        self.addCleanup(server.shutdown)

    def peer(self, host='localhost', trusted=True):
        exchange = HTTPSExchange(host, port=self.port, cafile=str(self.ca) if trusted else None)
        return WitnessClient(instance='lab', stream='admin', client_key=self.client,
                             witness_key=self.signer.public_key(), exchange=exchange)

    def test_real_tls_read_advance_conflict(self):
        peer = self.peer()
        self.assertEqual(peer.read(), ZERO)
        self.assertTrue(peer.advance(ZERO, ONE))
        self.assertFalse(peer.advance(ZERO, ONE))
        self.assertEqual(peer.read(), ONE)

    def test_untrusted_certificate(self):
        with self.assertRaises(WitnessUnavailable):
            self.peer(trusted=False).read()

    def test_hostname_mismatch(self):
        with self.assertRaises(WitnessUnavailable):
            self.peer(host='127.0.0.1').read()

    def test_redirect_refused(self):
        self.mode = 'redirect'
        with self.assertRaises(WitnessUnavailable):
            self.peer().read()

    def test_oversize_response(self):
        self.mode = 'oversize'
        with self.assertRaises(WitnessUnavailable):
            self.peer().read()

    def test_noncanonical_request(self):
        request = fresh_request('lab', 'admin')
        raw = encode_request(request, sign_request(request, self.client))
        self.assertEqual(decode_request(raw)[0], request)
        for bad in (raw + b' ', b'[' * MAX_MESSAGE, b'x' * (MAX_MESSAGE+1)):
            with self.assertRaises(WitnessProtocolError):
                decode_request(bad)

    def test_bad_configuration(self):
        for host in ('http://localhost', 'localhost/path', 'user@localhost'):
            with self.assertRaises(WitnessProtocolError):
                HTTPSExchange(host)
