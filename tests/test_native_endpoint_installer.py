"""Explicit disposable VM opt-in; never install on the user's machine."""
import os
import hashlib
import tempfile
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
        try:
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
            invoke(*args,'--manifest-sha256',pin)
            wait_for(4)
            config=command(str(sc),'qc',name).stdout
            self.assertRegex(config,r'(?m)^\s*START_TYPE\s*:\s*2\b')
            self.assertIn('NT SERVICE\\'+name,config)
            print('ENDPOINT_INSTALL_NATIVE=OK',flush=True)
            command(str(sc),'stop',name)
            wait_for(1)
            command(str(sc),'start',name)
            wait_for(4)
            print('ENDPOINT_INSTALL_RESTART=OK',flush=True)
            invoke('unregister')
            self.assertEqual(command(str(sc),'query',name,check=False).returncode,1060)
            self.assertEqual(descriptor(),original)
            self.assertTrue(root.is_dir())
            self.assertTrue((root/'data').is_dir())
            self.assertTrue((root/'installation.json').is_file())
            print('ENDPOINT_UNREGISTER_ROOT_RETAINED=OK',flush=True)
            if preview:
                print('ENDPOINT_EXTRACTED_PREVIEW_QUALIFIED=OK',flush=True)
        finally:
            # Fixture cleanup only; preserve protected data and let the VM expire.
            if command(str(sc),'query',name,check=False).returncode==0:
                command(str(sc),'config',name,'start=','disabled',check=False)
                command(str(sc),'stop',name,check=False)
                command(str(sc),'delete',name,check=False)
            if descriptor()!=original:
                command(str(system/'wevtutil.exe'),'sl','Security','/ca:'+original)
            self.assertEqual(descriptor(),original)
