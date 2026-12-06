import unittest
from dataclasses import replace
from bastion.integrity import MAX_BYTES, seal, verify


class IntegrityTests(unittest.TestCase):
    def setUp(self):
        self.key = b'k' * 32
        self.data = b'{"capacity":256}'
        self.cp = seal(self.data, self.key, instance='lab', purpose='config', generation=2)

    def check(self, data=None, cp=None, key=None, **kw):
        context = dict(instance='lab', purpose='config', expected_generation=2)
        context.update(kw)
        return verify(self.data if data is None else data, self.cp if cp is None else cp, self.key if key is None else key, **context)

    def test_valid(self): self.assertTrue(self.check())
    def test_changed_bytes(self): self.assertFalse(self.check(data=self.data+b' '))
    def test_wrong_key(self): self.assertFalse(self.check(key=b'x'*32))
    def test_wrong_instance(self): self.assertFalse(self.check(instance='other'))
    def test_wrong_purpose(self): self.assertFalse(self.check(purpose='offline_snapshot'))
    def test_old_generation(self):
        old = seal(self.data,self.key,instance='lab',purpose='config',generation=1)
        self.assertFalse(self.check(cp=old))
    def test_future_generation(self): self.assertFalse(self.check(expected_generation=1))
    def test_forged_generation(self):
        old = seal(self.data,self.key,instance='lab',purpose='config',generation=1)
        self.assertFalse(self.check(cp=replace(old,generation=2)))
    def test_tag_tamper(self): self.assertFalse(self.check(cp=replace(self.cp,tag=b'x'*32)))
    def test_digest_tamper(self): self.assertFalse(self.check(cp=replace(self.cp,digest=b'x'*32)))
    def test_invalid_checkpoint(self): self.assertFalse(self.check(cp='invalid'))
    def test_bool_generation(self):
        with self.assertRaises(ValueError): self.check(expected_generation=True)
    def test_oversize(self):
        with self.assertRaises(ValueError): self.check(data=b'x'*(MAX_BYTES+1))
    def test_short_key(self):
        with self.assertRaises(ValueError): self.check(key=b'x')
    def test_snapshot(self):
        cp=seal(b'snapshot',self.key,instance='lab',purpose='offline_snapshot',generation=2)
        self.assertTrue(self.check(data=b'snapshot',cp=cp,purpose='offline_snapshot'))
        self.assertFalse(self.check(data=b'old snapshot',cp=cp,purpose='offline_snapshot'))
