"""Explicit V82 remote-required SCM profile; dedicated synthetic service only.

The trusted SCM command line pins the witness identity and endpoint.
The private profile directory must be outside restorable service state.
No provisioning on start, no offline fallback, no public key discovery.
"""
import re
from pathlib import Path
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey, Ed25519PublicKey,
)
from .windows_service_secret import _entropy, _identity, _crypt, MAX_BLOB
from .remote_witness_client import WitnessClient
from .remote_witness_https import HTTPSExchange
from .demo import INSTANCE
from .local_admin import STREAM

_MAGIC = b'BASTION-WITNESS-CLIENT-v1\x00'
_FILES = {'client.dpapi', 'ca.pem'}
_MAX_CA = 65536


def _binding(sid, name):
    return _entropy(sid, name) + b'\x00remote-witness-client-v1'


def _pin(value):
    if type(value) is not str or not re.fullmatch(r'[0-9a-f]{64}', value):
        raise ValueError('explicit witness public key required')
    return Ed25519PublicKey.from_public_bytes(bytes.fromhex(value))


def _protect(seed, sid, name):
    if type(seed) is not bytes or len(seed) != 32:
        raise ValueError('invalid client key seed')
    return _crypt(_MAGIC + seed, _binding(sid, name), decrypt=False)


def _unprotect(raw, sid, name):
    if type(raw) is not bytes or not 1 <= len(raw) <= MAX_BLOB:
        raise ValueError('invalid client protected blob')
    plain = _crypt(raw, _binding(sid, name), decrypt=True)
    if len(plain) != len(_MAGIC) + 32 or not plain.startswith(_MAGIC):
        raise ValueError('wrong DPAPI witness purpose')
    return Ed25519PrivateKey.from_private_bytes(plain[len(_MAGIC):])


def _ca(raw):
    if type(raw) is not bytes or not 1 <= len(raw) <= _MAX_CA:
        raise ValueError('invalid CA bundle')
    import ssl
    # Validate explicit PEM trust anchors, never default to the machine store.
    ssl.create_default_context(cadata=raw.decode('ascii'))
    return raw


def provision(root, sid, name, seed, ca_pem):
    """One-time manual provisioning by the dedicated identity in a new root."""
    _identity(sid, name)
    from .windows_storage import create_root
    from .windows_evidence import _write
    ca_pem = _ca(ca_pem)
    protected = _protect(seed, sid, name)
    root = Path(root).absolute()
    create_root(root)
    _write(root, 'client.dpapi', protected)
    _write(root, 'ca.pem', ca_pem)


def load(root, sid, name, *, host, port, witness_pin):
    """Load existing exact inventory. Never create or modify credentials."""
    pinned = _pin(witness_pin)
    _identity(sid, name)
    from .windows_storage import check_root
    from .windows_evidence import _private
    root = Path(root)
    if not root.is_absolute() or root.resolve(strict=True) != root:
        raise ValueError('absolute unaliased profile root required')
    check_root(root)
    if {p.name for p in root.iterdir()} != _FILES:
        raise ValueError('unexpected remote profile inventory')
    for filename in sorted(_FILES):
        _private(root, root / filename)
    with (root / 'client.dpapi').open('rb') as f:
        key = _unprotect(f.read(MAX_BLOB + 1), sid, name)
    with (root / 'ca.pem').open('rb') as f:
        _ca(f.read(_MAX_CA + 1))
    # Trusted parent/owner and stable private profile are required.
    exchange = HTTPSExchange(host, port=port, cafile=str(root / 'ca.pem'))
    return WitnessClient(instance=INSTANCE, stream=STREAM, client_key=key,
                         witness_key=pinned, exchange=exchange)
