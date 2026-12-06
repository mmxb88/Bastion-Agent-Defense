import sqlite3
import tempfile
import unittest
from contextlib import closing
from pathlib import Path
from concurrent.futures import ThreadPoolExecutor
from bastion.audit import Audit, AuditError, ZERO
from bastion.admin import Credential


class AuditTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.path = Path(self.tmp.name) / 'audit.db'
        self.a = Audit(self.path, b'k'*32, stream='lab', capacity=4)
        self.zero = (0, ZERO)

    def append(self, checkpoint=None):
        return self.a.append(operation='approve', asset='api', actor='alice', outcome='contained', checkpoint=self.zero if checkpoint is None else checkpoint)

    def sql(self, query):
        with closing(sqlite3.connect(self.path)) as db, db:
            db.execute(query)

    def test_empty(self): self.assertEqual(self.a.verify(self.zero), self.zero)
    def test_append(self):
        one = self.append(); two = self.append(one)
        self.assertEqual(self.a.verify(one), two)
    def test_restart(self):
        one = self.append(); self.a = Audit(self.path,b'k'*32,stream='lab',capacity=4)
        self.assertEqual(self.a.verify(one), one)
    def test_modify(self):
        self.append(); self.sql("UPDATE audit SET payload='changed'")
        with self.assertRaises(AuditError): self.a.verify(self.zero)
    def test_delete_middle(self):
        self.append(); self.append(); self.sql('DELETE FROM audit WHERE seq=1')
        with self.assertRaises(AuditError): self.a.verify(self.zero)
    def test_truncate(self):
        one = self.append(); self.sql('DELETE FROM audit')
        with self.assertRaises(AuditError): self.a.verify(one)
    def test_wrong_checkpoint(self):
        self.append()
        with self.assertRaises(AuditError): self.a.verify((1,b'x'*32))
    def test_wrong_key(self):
        self.append(); other=Audit(self.path,b'x'*32,stream='lab')
        with self.assertRaises(AuditError): other.verify(self.zero)
    def test_wrong_stream(self):
        self.append(); other=Audit(self.path,b'k'*32,stream='other')
        with self.assertRaises(AuditError): other.verify(self.zero)
    def test_capacity(self):
        for _ in range(4): self.append()
        with self.assertRaises(AuditError): self.append()
        self.assertEqual(self.a.verify(self.zero)[0],4)
    def test_tampered_append_rejected(self):
        self.append(); self.sql("UPDATE audit SET tag=zeroblob(32)")
        with self.assertRaises(AuditError): self.append()
    def test_concurrent(self):
        with ThreadPoolExecutor(max_workers=4) as pool:
            rs=list(pool.map(lambda _:self.append(),range(4)))
        self.assertEqual(sorted(r[0] for r in rs),[1,2,3,4])
    def test_invalid_event(self):
        with self.assertRaises(ValueError): self.a.append(operation='',asset='api',actor='a',outcome='ok',checkpoint=self.zero)
    def test_invalid_checkpoint(self):
        with self.assertRaises(ValueError): self.a.verify((0,b'x'*32))
    def test_repr_secret(self):
        key=Credential(b'supersecret'*4,frozenset({'api'}),frozenset({'approve'}))
        self.assertNotIn('supersecret',repr(key))
