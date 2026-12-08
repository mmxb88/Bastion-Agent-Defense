import hashlib
import tempfile
import unittest
from pathlib import Path
from bastion.distribution_manifest import inventory,verify


class DistributionManifestTests(unittest.TestCase):
    def setUp(self):
        t=tempfile.TemporaryDirectory()
        self.addCleanup(t.cleanup)
        self.root=Path(t.name).resolve()
        (self.root/'package').mkdir()
        (self.root/'package'/'module.py').write_bytes(b'fixture')
        (self.root/'metadata.txt').write_bytes(b'metadata')
        self.manifest=inventory(self.root)
        self.pin=hashlib.sha256(self.manifest).hexdigest()

    def test_stable_inventory(self):
        self.assertEqual(inventory(self.root),self.manifest)
        self.assertTrue(verify(self.root,self.manifest,self.pin))

    def test_modified_file_refused(self):
        (self.root/'package'/'module.py').write_bytes(b'changed')
        with self.assertRaises(ValueError):
            verify(self.root,self.manifest,self.pin)

    def test_extra_file_refused(self):
        (self.root/'extra.py').write_bytes(b'extra')
        with self.assertRaises(ValueError):
            verify(self.root,self.manifest,self.pin)

    def test_missing_file_refused(self):
        (self.root/'metadata.txt').unlink()
        with self.assertRaises(ValueError):
            verify(self.root,self.manifest,self.pin)

    def test_manifest_pin_mismatch_refused(self):
        with self.assertRaises(ValueError):
            verify(self.root,self.manifest,'0'*64)

    def test_regenerated_manifest_not_accepted_under_old_pin(self):
        (self.root/'metadata.txt').write_bytes(b'changed')
        with self.assertRaises(ValueError):
            verify(self.root,inventory(self.root),self.pin)
