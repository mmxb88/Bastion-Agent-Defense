"""Native, disposable CI only; no real user data or access policy changes."""
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tempfile
import time
import unittest
import uuid
from test_native_scm_smoke import command


@unittest.skipUnless(sys.platform=='win32' and os.environ.get('GITHUB_ACTIONS')=='true'
                     and os.environ.get('BASTION_STATUS_OPERATOR_LAB')=='1',
                     'explicit disposable Windows CI opt-in required')
class NativeStatusOperatorTests(unittest.TestCase):
    def test_operator_can_read_only_projection_across_publication(self):
        stage=Path(os.environ['BASTION_SCM_STAGE']).resolve(strict=True)
        system=Path(os.environ['SystemRoot'])/'System32'
        sc,acl=(str(system/x) for x in ('sc.exe','icacls.exe'))
        names=['BastionScmLab'+uuid.uuid4().hex for _ in range(2)]
        owner,reader=[re.search(r'S-1-5-80-(?:\d+-){4}\d+',command(sc,'showsid',name).stdout).group(0)
                      for name in names]
        self.assertNotEqual(owner,reader)
        root=Path(tempfile.mkdtemp(prefix='BastionScmLab-',dir=os.environ['ProgramData'])).resolve()
        command(acl,str(root),'/inheritance:r','/grant:r',
                '*S-1-5-32-544:(OI)(CI)F','*S-1-5-18:(OI)(CI)F')
        data=root/'data'
        data.mkdir()
        shutil.copytree(stage,root/'packages')
        host=root/'scm_status_operator_host.py'
        shutil.copyfile(Path(__file__).with_name(host.name),host)

        def image(index,mode):
            return subprocess.list2cmdline([sys._base_executable,'-I','-B',str(host),
                    mode,names[index],(owner,reader)[index],owner,reader,str(data)])

        def query(name):
            p=command(sc,'query',name,check=False)
            if p.returncode==1060:
                return None
            self.assertEqual(p.returncode,0)
            return tuple(int(re.search(r'(?m)^\s*'+field+r'\s*:\s*(\d+)',p.stdout).group(1))
                         for field in ('STATE','WIN32_EXIT_CODE','SERVICE_EXIT_CODE'))

        def wait(name,target):
            deadline=time.monotonic()+180
            while time.monotonic()<deadline:
                state=query(name)
                self.assertIsNotNone(state)
                if state[0]==target:
                    self.assertEqual(state[1:],(0,0))
                    return
                if target==4 and state[0]==1:
                    self.fail('SCM admission refused: '+str(state))
                time.sleep(.25)
            self.fail('SCM state deadline exceeded')

        def cycle(index,mode):
            name=names[index]
            command(sc,'config',name,'binPath=',image(index,mode))
            command(sc,'start',name)
            wait(name,4)
            command(sc,'stop',name)
            wait(name,1)

        try:
            for i,name in enumerate(names):
                self.assertIsNone(query(name))
                command(sc,'create',name,'binPath=',image(i,'provision' if i==0 else 'read1'),
                        'start=','demand','type=','own','obj=','NT SERVICE\\'+name)
            command(acl,str(root),'/grant:r','*'+owner+':(OI)(CI)RX',
                    '*'+reader+':(OI)(CI)RX','/T')
            command(acl,str(data),'/grant:r','*'+owner+':(OI)(CI)M')
            cycle(0,'provision')
            cycle(1,'read1')
            print('ENDPOINT_OPERATOR_FIRST_READ_AND_DENIAL=OK',flush=True)
            cycle(0,'publish')
            cycle(1,'read2')
            print('ENDPOINT_OPERATOR_REPLACEMENT_READ_AND_DENIAL=OK',flush=True)
            cycle(0,'verify')
            print('ENDPOINT_OPERATOR_EVIDENCE_PRESERVED=OK',flush=True)
        finally:
            for name in reversed(names):
                if query(name) is not None:
                    command(sc,'stop',name,check=False)
                    command(sc,'delete',name,check=False)
                    deadline=time.monotonic()+30
                    while query(name) is not None and time.monotonic()<deadline:
                        time.sleep(.25)
                    self.assertIsNone(query(name))
        print('ENDPOINT_OPERATOR_LAB_SERVICES_REMOVED=OK',flush=True)
