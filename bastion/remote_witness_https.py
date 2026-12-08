"""Bounded canonical wire format and HTTPS client for the V82 witness.

No redirects, proxy discovery, retries or plaintext fallback. Timeout is
per blocking socket operation, not a total wall-clock deadline.
"""
import http.client
import json
import re
import ssl
import math
from .remote_witness_protocol import (
    Request, Response, WitnessProtocolError, _encode, _checkpoint,
)

MAX_MESSAGE = 2048
PATH = '/v1/witness'


def _hex(value, size):
    if type(value) is not str or not re.fullmatch('[0-9a-f]{%d}' % (size * 2), value):
        raise WitnessProtocolError('invalid wire hex')
    return bytes.fromhex(value)


def _cp(value):
    if type(value) is not list or len(value) != 2:
        raise WitnessProtocolError('invalid wire checkpoint')
    cp = (value[0], _hex(value[1], 32))
    _checkpoint(cp)
    return cp


def _pack(payload, signature):
    if type(signature) is not bytes or len(signature) != 64:
        raise WitnessProtocolError('invalid wire signature')
    raw = _encode([json.loads(payload), signature.hex()])
    if len(raw) > MAX_MESSAGE:
        raise WitnessProtocolError('wire message too large')
    return raw


def _unpack(raw):
    if type(raw) is not bytes or not 0 < len(raw) <= MAX_MESSAGE:
        raise WitnessProtocolError('invalid wire length')
    try:
        envelope = json.loads(raw.decode('ascii'))
        if type(envelope) is not list or len(envelope) != 2 or type(envelope[0]) is not list:
            raise WitnessProtocolError('invalid wire envelope')
        return envelope[0], _hex(envelope[1], 64)
    except (UnicodeError, ValueError, RecursionError) as exc:
        raise WitnessProtocolError('invalid wire envelope') from exc


def encode_request(request, signature):
    if type(request) is not Request:
        raise WitnessProtocolError('invalid request')
    return _pack(request.payload(), signature)


def decode_request(raw):
    items, signature = _unpack(raw)
    if len(items) != 7 or items[0] != 'bastion-witness-request-v1':
        raise WitnessProtocolError('invalid request version or shape')
    _, instance, stream, nonce, op, old, new = items
    if op == 'read' and old is None and new is None:
        request = Request(instance, stream, _hex(nonce, 32))
    elif op == 'advance':
        request = Request(instance, stream, _hex(nonce, 32), _cp(old), _cp(new))
    else:
        raise WitnessProtocolError('invalid request operation')
    if encode_request(request, signature) != raw:
        raise WitnessProtocolError('noncanonical request')
    return request, signature


def encode_response(request, response, signature):
    if type(response) is not Response:
        raise WitnessProtocolError('invalid response')
    return _pack(response.payload(request), signature)


def decode_response(request, raw):
    items, signature = _unpack(raw)
    if len(items) != 4 or items[0] != 'bastion-witness-response-v1':
        raise WitnessProtocolError('invalid response version or shape')
    _, request_hash, status, checkpoint = items
    response = Response(_hex(request_hash, 32), status, _cp(checkpoint))
    if encode_response(request, response, signature) != raw:
        raise WitnessProtocolError('noncanonical response')
    return response, signature


class HTTPSExchange:
    def __init__(self, host, *, port=443, cafile=None, timeout=5):
        if (type(host) is not str or not re.fullmatch(r'[A-Za-z0-9.-]{1,253}', host)
                or type(port) is not int or not 1 <= port <= 65535
                or type(timeout) not in (int, float) or not math.isfinite(timeout)
                or not 0 < timeout <= 30):
            raise WitnessProtocolError('invalid HTTPS configuration')
        self._host, self._port, self._timeout = host, port, timeout
        self._context = ssl.create_default_context(cafile=cafile)
        self._context.minimum_version = ssl.TLSVersion.TLSv1_2

    def __call__(self, request, signature):
        raw = encode_request(request, signature)
        connection = http.client.HTTPSConnection(self._host, self._port,
                    timeout=self._timeout, context=self._context)
        try:
            connection.request('POST', PATH, body=raw, headers={
                'Content-Type': 'application/json', 'Accept': 'application/json',
                'Connection': 'close', 'Accept-Encoding': 'identity'})
            with connection.getresponse() as response:
                if response.status != 200 or response.headers.get_all('Content-Type') != ['application/json']:
                    raise WitnessProtocolError('unexpected HTTP response')
                if response.headers.get_all('Transfer-Encoding') or response.headers.get_all('Content-Encoding'):
                    raise WitnessProtocolError('unsupported HTTP encoding')
                lengths = response.headers.get_all('Content-Length') or []
                if len(lengths) != 1 or not re.fullmatch(r'[1-9][0-9]{0,3}', lengths[0]):
                    raise WitnessProtocolError('invalid HTTP content length')
                size = int(lengths[0])
                if size > MAX_MESSAGE:
                    raise WitnessProtocolError('HTTP response too large')
                body = response.read(size)
                if len(body) != size:
                    raise WitnessProtocolError('truncated HTTP response')
                return decode_response(request, body)
        finally:
            connection.close()
