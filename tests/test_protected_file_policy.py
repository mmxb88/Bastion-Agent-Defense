import json
import os
import tempfile
import unittest
from hashlib import sha256
from pathlib import Path
from bastion.protected_file_policy import decode_policy,load_policy,MAX_POLICY


class ProtectedPolicyTests(unittest.TestCase):
    def setUp(self):
        tmp=tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root=Path(tmp.name).resolve()
        self.file=self.root/'fixture.txt'
        self.file.write_bytes(b'approved')
        self.data={'schema':1,'root':str(self.root),
                   'files':{'fixture.txt':sha256(b'approved').hexdigest()}}
        self.path=self.root/'policy.json'

    def encode(self,data=None):
        raw=json.dumps(self.data if data is None else data).encode('utf-8')
        return raw,sha256(raw).hexdigest()

    def test_approved_policy_load_and_drift(self):
        raw,pin=self.encode()
        self.path.write_bytes(raw)
        monitor=load_policy(self.path,pin)
        self.assertEqual(monitor.poll().status,'matched')
        self.file.write_bytes(b'changed')
        self.assertEqual(monitor.poll().changed,1)
        self.assertEqual(self.path.read_bytes(),raw)

    def test_changed_policy_refused(self):
        raw,pin=self.encode()
        self.data['files']['fixture.txt']='0'*64
        self.path.write_bytes(self.encode()[0])
        with self.assertRaises(ValueError):
            load_policy(self.path,pin)

    def test_malformed_policy_refused_even_with_matching_pin(self):
        for data in ({**self.data,'schema':True},{**self.data,'unknown':1},
                     {**self.data,'root':'relative'},{**self.data,'files':{}},
                     {**self.data,'files':{'../outside':'a'*64}},
                     {**self.data,'files':{'fixture.txt':'bad'}}):
            with self.subTest(data=data),self.assertRaises(ValueError):
                decode_policy(*self.encode(data))

    def test_duplicate_fields_refused(self):
        raw=self.encode()[0].replace(b'"schema": 1',b'"schema": 1, "schema": 1')
        with self.assertRaises(ValueError):
            decode_policy(raw,sha256(raw).hexdigest())

    def test_missing_policy_not_created(self):
        with self.assertRaises(FileNotFoundError):
            load_policy(self.path,self.encode()[1])
        self.assertFalse(self.path.exists())

    def test_hardlink_policy_refused(self):
        raw,pin=self.encode()
        self.path.write_bytes(raw)
        os.link(self.path,self.root/'alias.json')
        with self.assertRaises(ValueError):
            load_policy(self.path,pin)

    def test_policy_size_bounded(self):
        raw=b' '* (MAX_POLICY+1)
        self.path.write_bytes(raw)
        with self.assertRaises(ValueError):
            load_policy(self.path,sha256(raw).hexdigest())

    def test_no_current_host_enrollment(self):
        self.file.write_bytes(b'changed before load')
        monitor=decode_policy(*self.encode())
        self.assertEqual(monitor.poll().changed,1)

    def test_installed_policy_requires_pin_and_separate_root(self):
        from bastion.windows_endpoint_cli import _protected_monitor
        installed=self.root/'BastionEndpoint'
        installed.mkdir()
        external=self.root/'application'
        external.mkdir()
        (external/'fixture.txt').write_bytes(b'approved')
        roots=tuple(installed/'data'/name for name in ('state','keys','status'))
        self.assertIsNone(_protected_monitor(roots,None))
        raw,pin=self.encode({**self.data,'root':str(external)})
        path=installed/'protected-policy.json'
        path.write_bytes(raw)
        with self.assertRaises(ValueError):
            _protected_monitor(roots,None)
        self.assertEqual(_protected_monitor(roots,pin).poll().status,'matched')
        raw,pin=self.encode({**self.data,'root':str(installed)})
        path.write_bytes(raw)
        with self.assertRaises(ValueError):
            _protected_monitor(roots,pin)

    def test_install_plan_pin_bound_to_provision_and_runtime(self):
        from bastion.windows_install_plan import InstallPlan
        args=(r'C:\ProgramData\BastionEndpoint',r'C:\Python\python.exe','S-1-5-80-1-2-3-4-5')
        with self.assertRaises(ValueError):
            InstallPlan(*args,protected_pin='a'*64)
        p=InstallPlan(*args,code_pin='b'*64,protected_pin='a'*64)
        for mode in ('provision','run'):
            self.assertIn('--protected-policy-sha256 '+'a'*64,p.image(mode))

    def test_live_policy_replacement_latches(self):
        raw,pin=self.encode()
        self.path.write_bytes(raw)
        monitor=load_policy(self.path,pin)
        self.assertEqual(monitor.poll().status,'matched')
        self.path.write_bytes(raw+b' ')
        self.assertTrue(monitor.poll().policy_fault)
        self.path.write_bytes(raw)
        self.assertTrue(monitor.poll().policy_fault)
        self.assertEqual(load_policy(self.path,pin).poll().status,'matched')

    def test_live_policy_deletion_is_not_reenrollment(self):
        raw,pin=self.encode()
        self.path.write_bytes(raw)
        monitor=load_policy(self.path,pin)
        self.path.unlink()
        self.assertTrue(monitor.poll().policy_fault)
        self.assertFalse(self.path.exists())
