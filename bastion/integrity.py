"""Offline integrity verification against independently retained checkpoints."""
from dataclasses import dataclass
import hashlib
import hmac
import json
from .containment import _identifier

MAX_BYTES = 16 * 1024 * 1024


@dataclass(frozen=True)
class Checkpoint:
    instance: str
    purpose: str
    generation: int
    digest: bytes
    tag: bytes


def _context(instance, purpose, generation):
    if not _identifier(instance) or purpose not in ('config', 'offline_snapshot') or type(generation) is not int or not 1 <= generation < 2**53:
        raise ValueError('invalid checkpoint context')


def _key(key):
    if type(key) is not bytes or len(key) < 32:
        raise ValueError('invalid checkpoint key')


def _digest(data):
    if type(data) is not bytes or len(data) > MAX_BYTES:
        raise ValueError('invalid input bytes')
    return hashlib.sha256(data).digest()


def _tag(key, instance, purpose, generation, digest):
    payload = json.dumps(['bastion-integrity-v1', instance, purpose, generation, digest.hex()], ensure_ascii=True, separators=(',', ':')).encode('ascii')
    return hmac.digest(key, payload, 'sha256')


def seal(data, key, *, instance, purpose, generation):
    """Trusted provisioning only; never seal arbitrary recovered data."""
    _key(key)
    _context(instance, purpose, generation)
    digest = _digest(data)
    return Checkpoint(instance, purpose, generation, digest, _tag(key, instance, purpose, generation, digest))


def verify(data, checkpoint, key, *, instance, purpose, expected_generation):
    """Verify exact bytes and generation from an independent trusted source."""
    _key(key)
    _context(instance, purpose, expected_generation)
    digest = _digest(data)
    if type(checkpoint) is not Checkpoint or type(checkpoint.generation) is not int or (checkpoint.instance, checkpoint.purpose, checkpoint.generation) != (instance, purpose, expected_generation):
        return False
    if type(checkpoint.digest) is not bytes or len(checkpoint.digest) != 32 or type(checkpoint.tag) is not bytes or len(checkpoint.tag) != 32:
        return False
    expected = _tag(key, instance, purpose, expected_generation, digest)
    return hmac.compare_digest(digest, checkpoint.digest) and hmac.compare_digest(expected, checkpoint.tag)
