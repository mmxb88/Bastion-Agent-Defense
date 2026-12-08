"""Single-stream TLS witness reference server, loopback laboratory only.

A single request is processed at a time. Socket inactivity timeouts and a
fixed-window POST quota are not a global deadline or public DoS protection.
Provision storage and keys separately, in a trusted private directory.
"""
import math
import re
import ssl
import time
from http.server import BaseHTTPRequestHandler, HTTPServer
from cryptography.exceptions import InvalidSignature
from .remote_witness_https import PATH, MAX_MESSAGE, decode_request, encode_response
from .remote_witness_protocol import WitnessProtocolError
from .remote_witness_store import WitnessStore


class _Handler(BaseHTTPRequestHandler):
    protocol_version = 'HTTP/1.0'
    server_version = 'BastionWitnessLab/1'
    sys_version = ''

    def log_message(self, *args):
        pass

    def _reply(self, status, body=b''):
        self.close_connection = True
        self.send_response_only(status)
        self.send_header('Content-Length', str(len(body)))
        self.send_header('Connection', 'close')
        self.send_header('Cache-Control', 'no-store')
        if status == 200:
            self.send_header('Content-Type', 'application/json')
        self.end_headers()
        if body:
            self.wfile.write(body)

    def send_error(self, code, message=None, explain=None):
        self._reply(code)

    def do_POST(self):
        if not self.server.admit_request():
            self._reply(429)
            return
        if self.path != PATH:
            self._reply(404)
            return
        if (self.headers.get_all('Content-Type') != ['application/json']
                or any(self.headers.get_all(name) for name in
                       ('Transfer-Encoding', 'Content-Encoding', 'Expect'))):
            self._reply(400)
            return
        sizes = self.headers.get_all('Content-Length') or []
        if len(sizes) != 1 or not re.fullmatch(r'[1-9][0-9]{0,3}', sizes[0]):
            self._reply(400)
            return
        size = int(sizes[0])
        if size > MAX_MESSAGE:
            self._reply(413)
            return
        try:
            raw = self.rfile.read(size)
            if len(raw) != size:
                raise WitnessProtocolError('truncated request')
            request, signature = decode_request(raw)
        except (ValueError, OSError):
            self._reply(400)
            return
        try:
            response, signature = self.server.store.handle(request, signature)
            body = encode_response(request, response, signature)
        except (InvalidSignature, WitnessProtocolError):
            self._reply(403)
            return
        except Exception:
            # Never send storage internals, key material or an unsigned success.
            self._reply(503)
            return
        self._reply(200, body)


class WitnessHTTPServer(HTTPServer):
    """Explicitly loopback-only; no automatic credential or state provisioning."""
    def __init__(self, store, *, certfile, keyfile, port=0, timeout=3,
                 requests_per_minute=120):
        if (type(store) is not WitnessStore
                or type(port) is not int or not 0 <= port <= 65535
                or type(timeout) not in (int, float) or not math.isfinite(timeout)
                or not 0 < timeout <= 10
                or type(requests_per_minute) is not int
                or not 1 <= requests_per_minute <= 600):
            raise WitnessProtocolError('invalid witness server configuration')
        self.store = store
        self._timeout = timeout
        self._limit, self._count, self._window = requests_per_minute, 0, time.monotonic()
        self._tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        self._tls.minimum_version = ssl.TLSVersion.TLSv1_2
        self._tls.load_cert_chain(certfile, keyfile)
        super().__init__(('127.0.0.1', port), _Handler)

    def admit_request(self):
        now = time.monotonic()
        if now - self._window >= 60:
            self._window, self._count = now, 0
        if self._count >= self._limit:
            return False
        self._count += 1
        return True

    def get_request(self):
        raw, address = super().get_request()
        wrapped = None
        try:
            raw.settimeout(self._timeout)
            wrapped = self._tls.wrap_socket(raw, server_side=True, do_handshake_on_connect=False)
            wrapped.do_handshake()
            return wrapped, address
        except BaseException:
            (wrapped if wrapped is not None else raw).close()
            raise

    def handle_error(self, request, client_address):
        # No tracebacks or request contents in the reference service logs.
        pass
