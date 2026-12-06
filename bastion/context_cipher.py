"""AES-256-GCM protection for context evidence records; no plaintext fallback."""
import json
import os

MAX_PLAINTEXT=16384
OVERHEAD=28


class ContextCipher:
    """Dedicated key per journal; 96-bit random nonce, 128-bit authentication tag."""
    def __init__(self,key,*,instance):
        if (type(key) is not bytes or len(key)!=32 or type(instance) is not str
                or not 1<=len(instance)<=128 or not instance.isprintable() or not instance.strip()):
            raise ValueError('invalid encryption configuration')
        from cryptography.hazmat.primitives.ciphers.aead import AESGCM
        self._cipher=AESGCM(key)
        self._instance=instance

    def _aad(self,seq,previous):
        if type(seq) is not int or not 1<=seq<2**63-1 or type(previous) is not bytes or len(previous)!=32:
            raise ValueError('invalid record position')
        return json.dumps(['bastion-context-aesgcm-v1',self._instance,seq,previous.hex()],
                          ensure_ascii=True,separators=(',',':')).encode('ascii')

    def encrypt(self,payload,*,seq,previous):
        if type(payload) is not bytes or not 1<=len(payload)<=MAX_PLAINTEXT:
            raise ValueError('invalid plaintext')
        aad=self._aad(seq,previous)
        nonce=os.urandom(12)
        return nonce+self._cipher.encrypt(nonce,payload,aad)

    def decrypt(self,data,*,seq,previous):
        if type(data) is not bytes or not OVERHEAD<len(data)<=MAX_PLAINTEXT+OVERHEAD:
            raise ValueError('invalid encrypted record')
        return self._cipher.decrypt(data[:12],data[12:],self._aad(seq,previous))
