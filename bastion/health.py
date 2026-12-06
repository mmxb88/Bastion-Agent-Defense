"""Authenticated loopback readiness, not remote attestation."""
import hmac
import json
import math
import secrets
from time import time
from .health_guard import freshness_headers
from http.client import HTTPConnection, HTTPException
from subprocess import Popen
from .containment import _identifier
from .supervisor import Health


def _validate(key, instance):
    if type(key) is not bytes or len(key) < 32 or not _identifier(instance):
        raise ValueError('invalid health credentials')


def _hex(value):
    return type(value) is str and len(value) == 64 and all(c in '0123456789abcdef' for c in value)


def _tag(key, instance, nonce, purpose, status=0):
    data = json.dumps(['bastion-health-v1', instance, nonce, purpose, status], ensure_ascii=True, separators=(',', ':')).encode('ascii')
    return hmac.digest(key, data, 'sha256').hex()


class HealthEndpoint:
    """Dedicated local WSGI endpoint; never mount on a public listener."""
    def __init__(self, ready, key, *, instance):
        _validate(key, instance)
        if not callable(ready):
            raise ValueError('invalid readiness callback')
        self._ready, self._key, self._instance = ready, key, instance

    def __call__(self, env, begin):
        headers = [('Cache-Control', 'no-store'), ('Content-Length', '0')]
        nonce, tag = env.get('HTTP_X_BASTION_NONCE'), env.get('HTTP_X_BASTION_AUTH')
        if env.get('REMOTE_ADDR') != '127.0.0.1' or env.get('REQUEST_METHOD') != 'GET' or env.get('PATH_INFO') != '/healthz' or env.get('QUERY_STRING', '') or not _hex(nonce) or not _hex(tag) or not hmac.compare_digest(tag, _tag(self._key, self._instance, nonce, 'request')):
            begin('403 Forbidden', headers)
            return [b'']
        try:
            healthy = self._ready() is True
        except Exception:
            healthy = False
        status = 204 if healthy else 503
        if healthy:
            headers = headers[:1]
        headers.append(('X-Bastion-Proof', _tag(self._key, self._instance, nonce, 'response', status)))
        begin('204 No Content' if healthy else '503 Service Unavailable', headers)
        return [b'']


def authenticated_probe(process, port, key, *, instance, timeout=0.5, fresh=False):
    _validate(key, instance)
    if not isinstance(process, Popen) or type(port) is not int or not 1 <= port <= 65535 or type(timeout) not in (int, float) or not math.isfinite(timeout) or not 0 < timeout <= 5:
        raise ValueError('invalid probe settings')
    code = process.poll()
    if code is not None:
        return Health('process_exited', exit_code=code)
    nonce = secrets.token_hex(32)
    conn = HTTPConnection('127.0.0.1', port, timeout=timeout)
    try:
        headers = {'Connection': 'close', 'X-Bastion-Nonce': nonce, 'X-Bastion-Auth': _tag(key, instance, nonce, 'request')}
        if fresh:
            headers.update(freshness_headers(key, instance, nonce, int(time())))
        conn.request('GET', '/healthz', headers=headers)
        with conn.getresponse() as response:
            status = response.status
            proof = response.getheader('X-Bastion-Proof')
        if not _hex(proof) or not hmac.compare_digest(proof, _tag(key, instance, nonce, 'response', status)):
            result = Health('authentication_failed', http_status=status)
        else:
            result = Health('healthy' if status == 204 else 'unexpected_status', http_status=status)
    except (OSError, HTTPException):
        result = Health('transport_unavailable')
    finally:
        conn.close()
    code = process.poll()
    return Health('process_exited', exit_code=code) if code is not None else result
