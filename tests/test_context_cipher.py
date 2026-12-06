import unittest
from cryptography.exceptions import InvalidTag
from bastion.context_cipher import ContextCipher, MAX_PLAINTEXT, OVERHEAD


class CipherTests(unittest.TestCase):
    def setUp(self):
        self.key=b'k'*32
        self.c=ContextCipher(self.key,instance='lab')
        self.payload=b'private incident evidence'
        self.prev=bytes(32)

    def encrypt(self):
        return self.c.encrypt(self.payload,seq=1,previous=self.prev)

    def decrypt(self,data,**kw):
        opts=dict(seq=1,previous=self.prev)
        opts.update(kw)
        return self.c.decrypt(data,**opts)

    def test_roundtrip(self):
        data=self.encrypt()
        self.assertEqual(len(data),len(self.payload)+OVERHEAD)
        self.assertNotIn(self.payload,data)
        self.assertEqual(self.decrypt(data),self.payload)

    def test_fresh_nonce(self):
        records=[self.encrypt() for _ in range(1024)]
        self.assertEqual(len({x[:12] for x in records}),1024)

    def test_wrong_key(self):
        with self.assertRaises(InvalidTag):
            ContextCipher(b'x'*32,instance='lab').decrypt(self.encrypt(),seq=1,previous=self.prev)

    def test_wrong_instance(self):
        with self.assertRaises(InvalidTag):
            ContextCipher(self.key,instance='other').decrypt(self.encrypt(),seq=1,previous=self.prev)

    def test_sequence_and_previous_binding(self):
        data=self.encrypt()
        with self.assertRaises(InvalidTag): self.decrypt(data,seq=2)
        with self.assertRaises(InvalidTag): self.decrypt(data,previous=b'x'*32)

    def test_tamper_every_byte(self):
        data=self.encrypt()
        for i in range(len(data)):
            altered=data[:i]+bytes([data[i]^1])+data[i+1:]
            with self.assertRaises(InvalidTag): self.decrypt(altered)

    def test_size_limits(self):
        data=self.c.encrypt(b'x'*MAX_PLAINTEXT,seq=1,previous=self.prev)
        self.assertEqual(self.decrypt(data),b'x'*MAX_PLAINTEXT)
        for value in (b'',b'x'*(MAX_PLAINTEXT+1),'text'):
            with self.assertRaises(ValueError): self.c.encrypt(value,seq=1,previous=self.prev)
        for value in (b'x'*OVERHEAD,b'x'*(MAX_PLAINTEXT+OVERHEAD+1),'text'):
            with self.assertRaises(ValueError): self.decrypt(value)

    def test_strict_parameters(self):
        for key in (b'x'*16,b'x'*33,'x'*32):
            with self.assertRaises(ValueError): ContextCipher(key,instance='lab')
        for instance in ('',' ','x'*129):
            with self.assertRaises(ValueError): ContextCipher(self.key,instance=instance)
        for seq in (True,0,-1,2**63-1):
            with self.assertRaises(ValueError): self.c.encrypt(self.payload,seq=seq,previous=self.prev)
        with self.assertRaises(ValueError): self.decrypt(self.encrypt(),previous=b'x')

    def test_truncated_or_plaintext_refused(self):
        with self.assertRaises(InvalidTag): self.decrypt(self.encrypt()[:-1])
        with self.assertRaises(InvalidTag): self.decrypt(b'plaintext without authenticated data'*2)
