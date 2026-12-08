"""Explicit disposable VM opt-in; never install on the user's machine."""
import os
import hashlib
import json
import tempfile
import shutil
import uuid
from pathlib import Path
import re
import subprocess
import sys
import time
import unittest
from test_native_scm_smoke import command
from bastion.distribution_manifest import inventory


@unittest.skipUnless(sys.platform=='win32' and os.environ.get('GITHUB_ACTIONS')=='true'
                     and os.environ.get('BASTION_ENDPOINT_INSTALL_LAB')=='1',
                     'explicit disposable Windows CI opt-in required')
class NativeEndpointInstallerTests(unittest.TestCase):
    def test_install_restart_unregister_preserving_root(self):
        system=Path(os.environ['SystemRoot'])/'System32'
        sc=system/'sc.exe'
        ps=system/'WindowsPowerShell'/'v1.0'/'powershell.exe'
        name='BastionEndpoint'
        root=Path(os.environ['ProgramData']).resolve()/'BastionEndpoint'
        preview=os.environ.get('BASTION_INSTALL_PREVIEW')
        if preview:
            package=Path(preview).resolve(strict=True)
            installer=package/'deploy'/'windows'/'install_endpoint.py'
            stage=package/'packages'
        else:
            installer=Path(__file__).resolve().parents[1]/'deploy'/'windows'/'install_endpoint.py'
            stage=Path(os.environ['BASTION_SCM_STAGE']).resolve(strict=True)
        def descriptor():
            return command(str(ps),'-NoProfile','-NonInteractive','-Command',
               "$ErrorActionPreference='Stop'; (Get-WinEvent -ListLog Security).SecurityDescriptor").stdout.strip()
        original=descriptor()
        self.assertFalse(root.exists())
        self.assertEqual(command(str(sc),'query',name,check=False).returncode,1060)
        temporary=tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        manifest=Path(temporary.name)/'manifest.json'
        if preview:
            manifest.write_bytes((package/'packages.manifest.json').read_bytes())
            pin=(package/'packages.manifest.sha256').read_text(encoding='ascii').strip()
            self.assertEqual(manifest.read_bytes(),inventory(stage))
            self.assertEqual(pin,hashlib.sha256(manifest.read_bytes()).hexdigest())
        else:
            manifest.write_bytes(inventory(stage))
            pin=hashlib.sha256(manifest.read_bytes()).hexdigest()
        def invoke(*args,expected=0):
            proc=subprocess.run([sys.executable,'-B',str(installer),*args],
                                stdin=subprocess.DEVNULL,capture_output=True,text=True,timeout=300)
            self.assertEqual(proc.returncode,expected,proc.stdout+proc.stderr)
        def wait_for(target):
            deadline=time.monotonic()+180
            while time.monotonic()<deadline:
                result=command(str(sc),'query',name)
                values=[re.search(r'(?m)^\s*'+key+r'\s*:\s*(\d+)',result.stdout)
                        for key in ('STATE','WIN32_EXIT_CODE','SERVICE_EXIT_CODE')]
                self.assertTrue(all(values))
                current=tuple(int(x.group(1)) for x in values)
                if current[0]==target:
                    self.assertEqual(current[1:],(0,0))
                    return
                if target==4 and current[0]==1:
                    self.fail('service admission refused')
                time.sleep(.25)
            self.fail('service state deadline exceeded')
        critical_lab=os.environ.get('BASTION_INSTALL_CRITICAL_LAB')=='1'
        if critical_lab:
            self.assertEqual(os.environ.get('BASTION_INSTALL_PROTECTED_LAB'),'1')
            self.assertEqual(os.environ.get('BASTION_INSTALL_OPERATOR_LAB'),'1')
        protected_fixture=None
        operator=None
        operator_sid=None
        operator_root=None
        def operator_probe(expected):
            receipt=operator_root/'receipts'/(expected+'.json')
            image=subprocess.list2cmdline([sys._base_executable,'-I','-B',
                str(operator_root/'scm_installed_operator.py'),operator,operator_sid,expected])
            command(str(sc),'config',operator,'binPath=',image)
            command(str(sc),'start',operator)
            deadline=time.monotonic()+90
            while time.monotonic()<deadline:
                result=command(str(sc),'query',operator).stdout
                state=int(re.search(r'(?m)^\s*STATE\s*:\s*(\d+)',result).group(1))
                if state==4:
                    break
                if state==1:
                    self.fail('installed operator admission refused: '+expected+' '+
                              (receipt.read_text(encoding='ascii') if receipt.exists() else 'no lab receipt'))
                time.sleep(.25)
            else:
                self.fail('installed operator admission deadline')
            command(str(sc),'stop',operator)
            deadline=time.monotonic()+90
            while time.monotonic()<deadline:
                result=command(str(sc),'query',operator).stdout
                if re.search(r'(?m)^\s*STATE\s*:\s*1\b',result):
                    self.assertRegex(result,r'(?m)^\s*WIN32_EXIT_CODE\s*:\s*0\b')
                    return json.loads(receipt.read_text(encoding='ascii')) if expected.startswith('running_critical') else None
                time.sleep(.25)
            self.fail('installed operator stop deadline')
        try:
            if os.environ.get('BASTION_INSTALL_OPERATOR_LAB')=='1':
                operator='BastionScmLab'+uuid.uuid4().hex
                operator_sid=re.search(r'S-1-5-80-(?:\d+-){4}\d+',command(str(sc),'showsid',operator).stdout).group(0)
                operator_root=Path(tempfile.mkdtemp(prefix='BastionScmLab-',dir=os.environ['ProgramData'])).resolve()
                acl=str(system/'icacls.exe')
                command(acl,str(operator_root),'/inheritance:r','/grant:r',
                    '*S-1-5-32-544:(OI)(CI)F','*S-1-5-18:(OI)(CI)F')
                for filename in ('scm_installed_operator.py','scm_status_operator_host.py'):
                    shutil.copyfile(Path(__file__).with_name(filename),operator_root/filename)
                image=subprocess.list2cmdline([sys._base_executable,'-I','-B',
                    str(operator_root/'scm_installed_operator.py'),operator,operator_sid,'running'])
                command(str(sc),'create',operator,'binPath=',image,'start=','demand',
                    'type=','own','obj=','NT SERVICE\\'+operator)
                command(acl,str(operator_root),'/grant:r','*'+operator_sid+':(OI)(CI)RX','/T')
                if critical_lab:
                    receipts=operator_root/'receipts'
                    receipts.mkdir()
                    # Only this separate disposable probe directory is writable
                    # by the probe identity. Product ACLs are untouched.
                    command(acl,str(receipts),'/grant:r','*'+operator_sid+':(OI)(CI)M')
            args=('install','--staged-packages',str(stage),'--manifest',str(manifest),
                  '--confirm-trusted-staging','--auto-start')
            invoke(*args,'--manifest-sha256','0'*64,expected=2)
            self.assertFalse(root.exists())
            self.assertEqual(command(str(sc),'query',name,check=False).returncode,1060)
            self.assertEqual(descriptor(),original)
            print('ENDPOINT_INSTALL_WRONG_PIN_REFUSED=OK',flush=True)
            extra=stage/'unexpected-fixture.txt'
            with extra.open('xb') as f:
                f.write(b'disposable fixture')
            try:
                invoke(*args,'--manifest-sha256',pin,expected=2)
                self.assertFalse(root.exists())
                self.assertEqual(command(str(sc),'query',name,check=False).returncode,1060)
                self.assertEqual(descriptor(),original)
            finally:
                extra.unlink()
            print('ENDPOINT_INSTALL_TAMPER_REFUSED=OK',flush=True)
            if os.environ.get('BASTION_INSTALL_PROTECTED_LAB')=='1':
                self.assertIsNotNone(operator)
                app=Path(tempfile.mkdtemp(prefix='BastionAppLab-',dir=os.environ['ProgramData'])).resolve()
                # Inert disposable fixture only: authenticated identities can read,
                # but only administrators/SYSTEM can modify. Before SCM registration
                # the future virtual service SID cannot be resolved by icacls.
                command(str(system/'icacls.exe'),str(app),'/inheritance:r','/grant:r',
                        '*S-1-5-32-544:(OI)(CI)F','*S-1-5-18:(OI)(CI)F','*S-1-5-11:(OI)(CI)RX')
                protected_fixture=app/'fixture.txt'
                protected_fixture.write_bytes(b'approved')
                policy=Path(temporary.name)/'protected.json'
                policy_data=dict(schema=1,root=str(app),files={'fixture.txt':hashlib.sha256(b'approved').hexdigest()})
                if critical_lab:
                    policy_data.update(schema=2,critical_files=['fixture.txt'])
                raw=json.dumps(policy_data).encode('utf-8')
                policy.write_bytes(raw)
                policy=policy.resolve(strict=True)
                policy_pin=hashlib.sha256(raw).hexdigest()
                from bastion.protected_file_policy import load_policy
                preflight=load_policy(policy,policy_pin).poll()
                self.assertEqual((preflight.status,preflight.matched),('matched',1),repr(preflight))
                print('ENDPOINT_PROTECTED_POLICY_ADMIN_PREFLIGHT=OK',flush=True)
                invoke(*args,'--manifest-sha256',pin,'--protected-policy',str(policy),'--protected-policy-sha256','0'*64,expected=2)
                self.assertFalse(root.exists())
                self.assertEqual(command(str(sc),'query',name,check=False).returncode,1060)
                self.assertEqual(descriptor(),original)
                print('ENDPOINT_PROTECTED_POLICY_WRONG_PIN_REFUSED=OK',flush=True)
                args+=('--protected-policy',str(policy),'--protected-policy-sha256',policy_pin)
            if operator is not None:
                args+=('--status-reader-sid',operator_sid)
            invoke(*args,'--manifest-sha256',pin)
            wait_for(4)
            config=command(str(sc),'qc',name).stdout
            self.assertRegex(config,r'(?m)^\s*START_TYPE\s*:\s*2\b')
            self.assertIn('NT SERVICE\\'+name,config)
            print('ENDPOINT_INSTALL_NATIVE=OK',flush=True)
            if operator is not None:
                operator_probe('running')
                print('ENDPOINT_INSTALLED_OPERATOR_READ_AND_DENIAL=OK',flush=True)
            command(str(sc),'stop',name)
            wait_for(1)
            if protected_fixture is not None:
                protected_fixture.write_bytes(b'changed during stop')
            command(str(sc),'start',name)
            wait_for(4)
            print('ENDPOINT_INSTALL_RESTART=OK',flush=True)
            if operator is not None:
                first_critical=operator_probe('running_critical' if critical_lab else 'running_protected' if protected_fixture is not None else 'running')
                if protected_fixture is not None:
                    print('ENDPOINT_PROTECTED_FILE_RESTART_DRIFT=OK',flush=True)
                print('ENDPOINT_INSTALLED_OPERATOR_RESTART=OK',flush=True)
            if critical_lab:
                # The previous restricted operator probe proved the first
                # urgent entry. Do not grant the test administrator read
                # access to private service-owned status or evidence.
                self.assertIn(first_critical['head'],first_critical['urgent'])
                print('ENDPOINT_CRITICAL_RESTART_URGENT=OK',flush=True)
                protected_fixture.write_bytes(b'approved')
                restored=operator_probe('running_critical_restored')
                self.assertEqual(restored['sensor'],'matched')
                self.assertIn(first_critical['head'],restored['urgent'])
                self.assertGreaterEqual(restored['head'],first_critical['head'])
                print('ENDPOINT_CRITICAL_RESTORE_OBSERVED=OK',flush=True)
                protected_fixture.unlink()
                deleted=operator_probe('running_critical_deleted')
                self.assertIn(deleted['head'],deleted['urgent'])
                self.assertGreater(deleted['head'],restored['head'])
                self.assertIn(first_critical['head'],deleted['urgent'])
                self.assertFalse(protected_fixture.exists())
                print('ENDPOINT_CRITICAL_LIVE_DELETION_RETAINED=OK',flush=True)
            integrity_lab=os.environ.get('BASTION_INSTALL_INTEGRITY_LAB')=='1'
            policy_lab=os.environ.get('BASTION_INSTALL_POLICY_FAULT_LAB')=='1'
            self.assertFalse(integrity_lab and policy_lab)
            if policy_lab:
                self.assertIsNotNone(protected_fixture)
                self.assertIsNotNone(operator)
                policy_path=root/'protected-policy.json'
                approved=policy_path.read_bytes()
                self.assertEqual(hashlib.sha256(approved).hexdigest(),policy_pin)
                self.assertIn('--protected-policy-sha256 '+policy_pin,config)
                policy_path.write_bytes(approved+b' ')
                deadline=time.monotonic()+90
                while time.monotonic()<deadline:
                    output=command(str(sc),'query',name).stdout
                    if re.search(r'(?m)^\s*STATE\s*:\s*1\b',output):
                        self.assertRegex(output,r'(?m)^\s*WIN32_EXIT_CODE\s*:\s*1066\b')
                        break
                    time.sleep(.25)
                else:
                    self.fail('policy fault did not stop service: '+output)
                operator_probe('stopped_policy_fault')
                self.assertEqual(policy_path.read_bytes(),approved+b' ')
                print('ENDPOINT_LIVE_POLICY_INTEGRITY_FAULT_RETAINED=OK',flush=True)
                # A trusted lab administrator restores the exact original bytes
                # only after observing the failure. No automatic product repair.
                policy_path.write_bytes(approved)
                operator_probe('stopped_policy_fault')
                print('ENDPOINT_POLICY_FAULT_HISTORICAL_AFTER_RESTORE=OK',flush=True)
            if integrity_lab:
                self.assertIsNotNone(operator)
                baseline=(root/'code.manifest.json').read_bytes()
                code_pin=hashlib.sha256(baseline).hexdigest()
                self.assertIn('--installed-code-sha256 '+code_pin,config)
                extra=root/'code'/'integrity-fixture.txt'
                with extra.open('xb') as f:
                    f.write(b'inert qualification fixture')
                deadline=time.monotonic()+90
                while time.monotonic()<deadline:
                    output=command(str(sc),'query',name).stdout
                    if re.search(r'(?m)^\s*STATE\s*:\s*1\b',output):
                        self.assertRegex(output,r'(?m)^\s*WIN32_EXIT_CODE\s*:\s*1066\b')
                        break
                    time.sleep(.25)
                else:
                    self.fail('integrity drift did not stop service')
                operator_probe('stopped_fault')
                self.assertEqual((root/'code.manifest.json').read_bytes(),baseline)
                print('ENDPOINT_INSTALLED_INTEGRITY_DRIFT_RETAINED=OK',flush=True)
            invoke('unregister')
            self.assertEqual(command(str(sc),'query',name,check=False).returncode,1060)
            self.assertEqual(descriptor(),original)
            self.assertTrue(root.is_dir())
            self.assertTrue((root/'data').is_dir())
            self.assertTrue((root/'installation.json').is_file())
            print('ENDPOINT_UNREGISTER_ROOT_RETAINED=OK',flush=True)
            if operator is not None:
                operator_probe('not_installed_policy_fault' if policy_lab else 'not_installed_fault' if integrity_lab else 'not_installed')
                print('ENDPOINT_INSTALLED_OPERATOR_HISTORICAL=OK',flush=True)
            if preview:
                print('ENDPOINT_EXTRACTED_PREVIEW_QUALIFIED=OK',flush=True)
        finally:
            if operator is not None:
                command(str(sc),'stop',operator,check=False)
                command(str(sc),'delete',operator,check=False)
            # Fixture cleanup only; preserve protected data and let the VM expire.
            if command(str(sc),'query',name,check=False).returncode==0:
                command(str(sc),'config',name,'start=','disabled',check=False)
                command(str(sc),'stop',name,check=False)
                command(str(sc),'delete',name,check=False)
            if descriptor()!=original:
                command(str(system/'wevtutil.exe'),'sl','Security','/ca:'+original)
            self.assertEqual(descriptor(),original)
