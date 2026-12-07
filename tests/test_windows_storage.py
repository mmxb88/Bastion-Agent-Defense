import tempfile
import sys
import unittest
from pathlib import Path
from bastion.windows_storage import diagnostic,create_root,check_root,check_child
from bastion.windows_acl import _run,_WIDEN
from bastion.local_service import initialize

@unittest.skipUnless(sys.platform=='win32','native Windows storage')
class StorageTests(unittest.TestCase):
    def test_real_sqlite_files(self):
        r=diagnostic()
        self.assertTrue(r['root_acl_at_creation'])
        self.assertEqual(r['restricted_inherited_dacl'],['fixture.db','fixture.db-journal','fixture.db-shm','fixture.db-wal'])
        self.assertTrue(r['rollback'])
        self.assertTrue(r['reopen'])
        self.assertEqual(r['persistent_service'],'unsupported')

    def test_create_refuses_existing(self):
        with tempfile.TemporaryDirectory() as tmp:
            root=Path(tmp)/'state'
            create_root(root)
            f=root/'fixture'
            f.write_bytes(b'synthetic')
            with self.assertRaises(OSError): create_root(root)
            self.assertEqual(f.read_bytes(),b'synthetic')
            check_root(root)

    def test_child_widening_refused(self):
        with tempfile.TemporaryDirectory() as tmp:
            root=Path(tmp)/'state'
            create_root(root)
            f=root/'fixture'
            f.write_bytes(b'synthetic')
            check_child(root,f)
            _run(f,_WIDEN)
            with self.assertRaises(ValueError): check_child(root,f)

    def test_root_widening_refused(self):
        with tempfile.TemporaryDirectory() as tmp:
            root=Path(tmp)/'state'
            create_root(root)
            f=root/'fixture'
            f.write_bytes(b'synthetic')
            _run(root,_WIDEN)
            with self.assertRaises(ValueError): check_child(root,f)

    def test_persistent_still_disabled(self):
        with tempfile.TemporaryDirectory() as tmp:
            root=Path(tmp)/'state'
            with self.assertRaises(RuntimeError):
                initialize(root,password=b'synthetic-v75-long-passphrase')
            self.assertFalse(root.exists())
