"""V82 candidate: signed witness messages; no transport or persistent server.

Separate Ed25519 client and witness keys. The response binds the exact
request; freshness depends on a newly generated challenge for each call.
"""
from dataclasses import dataclass
import hashlib
import json
import re
import secrets
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey, Ed25519PublicKey,
)


class WitnessProtocolError(ValueError):
    pass


def _name(value):
    if type(value) is not str or not re.fullmatch(r'[A-Za-z0-9_-]{1,80}', value):
        raise WitnessProtocolError('invalid witness identity')
    return value


def _checkpoint(value):
    if (type(value) is not tuple or len(value) != 2
            or type(value[0]) is not int or not 0 <= value[0] < 2**63-1
            or type(value[1]) is not bytes or len(value[1]) != 32
            or (value[0] == 0 and value[1] != bytes(32))):
        raise WitnessProtocolError('invalid checkpoint')
    return [value[0], value[1].hex()]


def _encode(items):
    return json.dumps(items, ensure_ascii=True, separators=(',', ':')).encode('ascii')


@dataclass(frozen=True)
class Request:
    instance: str
    stream: str
    nonce: bytes
    old: tuple | None = None
    new: tuple | None = None

    def payload(self):
        if type(self.nonce) is not bytes or len(self.nonce) != 32:
            raise WitnessProtocolError('invalid challenge')
        if self.old is None and self.new is None:
            op, old, new = 'read', None, None
        else:
            op, old, new = 'advance', _checkpoint(self.old), _checkpoint(self.new)
            if new[0] != old[0] + 1:
                raise WitnessProtocolError('invalid transition')
        return _encode(['bastion-witness-request-v1', _name(self.instance),
                        _name(self.stream), self.nonce.hex(), op, old, new])


def fresh_request(instance, stream, *, old=None, new=None):
    request = Request(instance, stream, secrets.token_bytes(32), old, new)
    request.payload()
    return request


def sign_request(request, key):
    if type(request) is not Request or not isinstance(key, Ed25519PrivateKey):
        raise WitnessProtocolError('invalid request signer')
    return key.sign(request.payload())


def verify_request(request, signature, key, *, instance, stream):
    if (type(request) is not Request or not isinstance(key, Ed25519PublicKey)
            or type(signature) is not bytes or len(signature) != 64):
        raise WitnessProtocolError('invalid signed request')
    if request.instance != instance or request.stream != stream:
        raise WitnessProtocolError('request scope mismatch')
    key.verify(signature, request.payload())


@dataclass(frozen=True)
class Response:
    request_hash: bytes
    status: str
    checkpoint: tuple

    def payload(self, request):
        if type(request) is not Request:
            raise WitnessProtocolError('invalid request')
        if (type(self.request_hash) is not bytes or len(self.request_hash) != 32
                or self.request_hash != hashlib.sha256(request.payload()).digest()):
            raise WitnessProtocolError('response request mismatch')
        cp = _checkpoint(self.checkpoint)
        if request.old is None:
            if self.status != 'read':
                raise WitnessProtocolError('unexpected read response')
        elif self.status == 'advanced':
            if self.checkpoint != request.new:
                raise WitnessProtocolError('wrong committed checkpoint')
        elif self.status == 'conflict':
            if self.checkpoint == request.old:
                raise WitnessProtocolError('invalid conflict')
        else:
            raise WitnessProtocolError('unexpected advance response')
        return _encode(['bastion-witness-response-v1', self.request_hash.hex(),
                        self.status, cp])


def sign_response(request, status, checkpoint, key):
    if type(request) is not Request or not isinstance(key, Ed25519PrivateKey):
        raise WitnessProtocolError('invalid response signer')
    response = Response(hashlib.sha256(request.payload()).digest(), status, checkpoint)
    return response, key.sign(response.payload(request))


def verify_response(request, response, signature, pinned_key):
    if (type(response) is not Response or not isinstance(pinned_key, Ed25519PublicKey)
            or type(signature) is not bytes or len(signature) != 64):
        raise WitnessProtocolError('invalid signed response')
    pinned_key.verify(signature, response.payload(request))
    return response.status, response.checkpoint
