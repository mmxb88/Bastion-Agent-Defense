"""Versioned local credential envelope. Fixed bounded KDF; no plaintext fallback."""
import os

MAGIC=b'BASTION-VAULT-v1\x00'
MAX_PLAINTEXT=8192
MAX_ENVELOPE=len(MAGIC)+16+12+MAX_PLAINTEXT+16


def validate_password(password):
    if type(password) is not bytes or not 16<=len(password)<=1024:
        raise ValueError('passphrase must contain 16 to 1024 UTF-8 bytes')


def _key(password,salt):
    from cryptography.hazmat.primitives.kdf.scrypt import Scrypt
    validate_password(password)
    return Scrypt(salt=salt,length=32,n=2**17,r=8,p=1).derive(password)


def seal_credentials(data,password):
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM
    if type(data) is not bytes or not 1<=len(data)<=MAX_PLAINTEXT:
        raise ValueError('invalid credential payload')
    validate_password(password)
    salt,nonce=os.urandom(16),os.urandom(12)
    aad=MAGIC+salt
    return aad+nonce+AESGCM(_key(password,salt)).encrypt(nonce,data,aad)


def open_credentials(envelope,password):
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM
    from cryptography.exceptions import InvalidTag
    validate_password(password)
    offset=len(MAGIC)
    if (type(envelope) is not bytes or not offset+16+12+16<len(envelope)<=MAX_ENVELOPE
            or not envelope.startswith(MAGIC)):
        raise ValueError('invalid credential envelope')
    salt=envelope[offset:offset+16]
    nonce=envelope[offset+16:offset+28]
    try:
        return AESGCM(_key(password,salt)).decrypt(nonce,envelope[offset+28:],envelope[:offset+16])
    except InvalidTag as exc:
        raise ValueError('credential unlock failed') from exc
