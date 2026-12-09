import hashlib
import sys
import tempfile
import time
import unittest
from pathlib import Path
from bastion.distribution_manifest import inventory
from bastion.integrity_setup import configure_references
from bastion.windows_endpoint_gui import ReferenceDialog


class IntegritySetupTests(unittest.TestCase):
    def setUp(self):
        tmp=tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.base=Path(tmp.name).resolve()
        self.policy=self.base/'policy.json'
        self.policy.write_bytes(b'approved')
        self.code=self.base/'code'
        self.code.mkdir()
        (self.code/'fixture.py').write_bytes(b'original')
        self.manifest=self.base/'manifest.json'
        raw=inventory(self.code)
        self.manifest.write_bytes(raw)
        self.values=(str(self.policy),hashlib.sha256(b'approved').hexdigest(),
                     str(self.code),str(self.manifest),hashlib.sha256(raw).hexdigest())

    def test_explicit_references_and_no_file_changes(self):
        before=self.policy.read_bytes(),self.manifest.read_bytes()
        policy,distribution=configure_references(self.values)
        self.assertEqual(policy.poll().current,'matched')
        self.assertEqual(distribution.poll().current,'matched')
        self.assertEqual(before,(self.policy.read_bytes(),self.manifest.read_bytes()))

    def test_incomplete_or_incorrect_reference_rejected(self):
        for values in (('',)*5,(self.values[0],'','','',''),
                       ('','',self.values[2],self.values[3],''),
                       self.values[:-1]+('0'*64,)):
            with self.subTest(values=values),self.assertRaises(ValueError):
                configure_references(values)

    def test_existing_watch_cannot_be_replaced_and_missing_watch_can_be_added(self):
        policy,dist=configure_references(self.values)
        with self.assertRaises(ValueError):
            configure_references(self.values,policy_watch=policy)
        with self.assertRaises(ValueError):
            configure_references(self.values,distribution_watch=dist)
        self.policy.write_bytes(b'changed')
        self.assertEqual(policy.poll().current,'changed')
        same,added=configure_references(('', '')+self.values[2:],policy_watch=policy)
        self.assertIs(same,policy)
        self.assertEqual(same.poll().last_fault,'changed')
        self.assertEqual(added.poll().current,'matched')

    @unittest.skipUnless(sys.platform=='win32','native Windows Tk required')
    def test_dialog_accepts_independent_reference_and_cancel_has_no_result(self):
        import tkinter as tk
        root=tk.Tk()
        try:
            dialog=ReferenceDialog(root,None,None)
            for entry,value in zip(dialog.entries,self.values):
                entry.insert(0,value)
            dialog.submit()
            deadline=time.monotonic()+10
            while not dialog.closed and time.monotonic()<deadline:
                root.update()
                time.sleep(.02)
            self.assertTrue(dialog.closed)
            self.assertIsNotNone(dialog.result)
            policy,dist=dialog.result
            self.assertEqual(policy.poll().current,'matched')
            self.assertEqual(dist.poll().current,'matched')
            cancelled=ReferenceDialog(root,policy,None)
            self.assertEqual(str(cancelled.entries[0].cget('state')),'disabled')
            cancelled.close()
            self.assertIsNone(cancelled.result)
        finally:
            root.destroy()
