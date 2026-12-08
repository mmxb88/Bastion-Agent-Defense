from bastion.audit import Audit,AuditError
from bastion.checkpoint_store import CheckpointStore
from bastion.endpoint_journal import EndpointJournal
from bastion.endpoint_review import EndpointReport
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


class RemoteEndpointJournalTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        root = Path(tmp.name).resolve()
        self.db = root / 'witness.db'
        self.local = root / 'local'
        self.local.mkdir()
        self.open_local(initialize=True)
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

    def open_local(self,initialize=False):
        return (Audit(self.local/'audit.db',b'a'*32,stream='endpoint'),
                CheckpointStore(self.local/'primary.db',b'p'*32,instance='lab',stream='endpoint',initialize=initialize),
                CheckpointStore(self.local/'witness.db',b'w'*32,instance='lab',stream='endpoint',initialize=initialize))

    def journal(self,**kw):
        opts=dict(asset='lab',host='localhost',port=self.server.server_port,
                  cafile=self.cert,timeout=1,client_key=self.client,witness_key=self.signer.public_key())
        opts.update(kw)
        return EndpointJournal.https_witnessed(*self.open_local(),**opts)

    def open(self, **kwargs):
        return WitnessStore(self.db, instance='lab', stream='endpoint',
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
        return WitnessClient(instance='lab', stream='endpoint', client_key=client or self.client,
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

    def test_actual_https_retention_and_reopen(self):
        self.start()
        journal=self.journal()
        result=journal.record(EndpointReport('limited','urgent_review',triage='urgent_review'))
        self.assertEqual(result.sequence,1)
        self.assertEqual(self.peer().read()[0],1)
        self.stop()
        self.store=self.open()
        self.start()
        self.assertEqual(self.journal().latest(),result)
        print('ENDPOINT_HTTPS_REOPEN=OK',flush=True)

    def test_all_local_rollback_rejected(self):
        self.start()
        journal=self.journal()
        before={p.name:p.read_bytes() for p in self.local.iterdir()}
        journal.record(EndpointReport('degraded'))
        for name,raw in before.items():
            (self.local/name).write_bytes(raw)
        with self.assertRaises(AuditError):
            self.journal()
        self.assertEqual(self.peer().read()[0],1)
        self.assertEqual({p.name:p.read_bytes() for p in self.local.iterdir()},before)
        print('ENDPOINT_HTTPS_LOCAL_ROLLBACK=OK',flush=True)

    def test_unavailable_witness_latches_existing_journal(self):
        self.start()
        journal=self.journal()
        journal.record(EndpointReport('degraded'))
        before={p.name:p.read_bytes() for p in self.local.iterdir()}
        self.stop()
        with self.assertRaises(AuditError):
            journal.latest()
        with self.assertRaises(AuditError):
            journal.record(EndpointReport('degraded'))
        self.assertEqual({p.name:p.read_bytes() for p in self.local.iterdir()},before)
        print('ENDPOINT_HTTPS_OUTAGE=OK',flush=True)

    def test_wrong_tls_hostname_refused(self):
        self.start()
        with self.assertRaises(AuditError):
            self.journal(host='127.0.0.1')

    def test_wrong_signing_key_refused(self):
        self.start()
        with self.assertRaises(AuditError):
            self.journal(witness_key=Ed25519PrivateKey.generate().public_key())


    def test_lost_https_ack_after_remote_commit(self):
        import socket
        from unittest.mock import patch
        from bastion.remote_witness_server import _Handler
        self.start()
        journal=self.journal()
        _,primary,witness=self.open_local()
        before=(self.local/'primary.db').read_bytes(),(self.local/'witness.db').read_bytes()
        original=self.store.handle
        original_reply=_Handler._reply
        advances=[]
        pending=threading.Event()

        def handle(request,signature):
            result=original(request,signature)
            if request.old is not None:
                advances.append(request.new)
                pending.set()
            return result

        def disconnect(handler,status,body=b''):
            if status==200 and pending.is_set():
                pending.clear()
                handler.close_connection=True
                handler.connection.shutdown(socket.SHUT_RDWR)
                return
            return original_reply(handler,status,body)

        with patch.object(self.store,'handle',side_effect=handle),patch.object(_Handler,'_reply',disconnect):
            with self.assertRaises(AuditError):
                journal.record(EndpointReport('degraded','urgent_review',triage='urgent_review'))
            self.assertEqual(len(advances),1)
            with self.assertRaises(AuditError):
                journal.record(EndpointReport('degraded'))
            self.assertEqual(len(advances),1)
        self.assertEqual(self.peer().read(),advances[0])
        self.assertEqual((primary.read(),witness.read()),(ZERO,ZERO))
        self.assertEqual(((self.local/'primary.db').read_bytes(),
                          (self.local/'witness.db').read_bytes()),before)
        self.assertEqual(self.open_local()[0].verify(ZERO),advances[0])
        with self.assertRaises(AuditError):
            self.journal()
        print('ENDPOINT_HTTPS_LOST_ACK=OK',flush=True)

    def test_https_rejection_before_remote_commit(self):
        from unittest.mock import patch
        self.start()
        journal=self.journal()
        original=self.store.handle
        _,primary,witness=self.open_local()
        attempts=[]
        def handle(request,signature):
            if request.old is not None:
                attempts.append(request.new)
                raise OSError('fixture storage unavailable before advance')
            return original(request,signature)
        with patch.object(self.store,'handle',side_effect=handle):
            with self.assertRaises(AuditError):
                journal.record(EndpointReport('degraded'))
            with self.assertRaises(AuditError):
                journal.latest()
        self.assertEqual(len(attempts),1)
        self.assertEqual(self.peer().read(),ZERO)
        self.assertEqual((primary.read(),witness.read()),(ZERO,ZERO))
        self.assertEqual(self.open_local()[0].verify(ZERO),attempts[0])
        with self.assertRaises(AuditError):
            self.journal()
        print('ENDPOINT_HTTPS_PRECOMMIT_REJECTION=OK',flush=True)
