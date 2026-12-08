"""Disposable native restart lab: protected state never opened by runner admin."""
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
                     and os.environ.get('BASTION_SCM_ENDPOINT_PERSISTENT')=='1',
                     'explicit disposable Windows CI opt-in required')
class NativeEndpointPersistentScmTests(unittest.TestCase):
    def test_protected_state_survives_two_real_service_restarts(self):
        stage=Path(os.environ['BASTION_SCM_STAGE']).resolve(strict=True)
        name='BastionScmLab'+uuid.uuid4().hex
        system=Path(os.environ['SystemRoot'])/'System32'
        sc,acl,eventlog=(str(system/x) for x in ('sc.exe','icacls.exe','wevtutil.exe'))
        ps=str(system/'WindowsPowerShell'/'v1.0'/'powershell.exe')
        ids=set(re.findall(r'S-1-5-80-(?:\d+-){4}\d+',command(sc,'showsid',name).stdout))
        self.assertEqual(len(ids),1)
        sid=ids.pop()
        def powershell(script):
            return command(ps,'-NoProfile','-NonInteractive','-Command',script).stdout.strip()
        def descriptor():
            value=powershell("$ErrorActionPreference='Stop'; (Get-WinEvent -ListLog Security).SecurityDescriptor")
            self.assertTrue(value and 'D:' in value)
            return value
        def query():
            result=command(sc,'query',name,check=False)
            if result.returncode==1060:
                return None
            if result.returncode:
                raise RuntimeError('SCM query failed')
            matches=[re.search(r'(?m)^\s*'+field+r'\s*:\s*(\d+)',result.stdout)
                     for field in ('STATE','WIN32_EXIT_CODE','SERVICE_EXIT_CODE')]
            if not all(matches):
                raise RuntimeError('SCM status unavailable')
            return tuple(int(m.group(1)) for m in matches)
        def wait_for(state,timeout=180):
            deadline=time.monotonic()+timeout
            while time.monotonic()<deadline:
                current=query()
                if current is None:
                    raise RuntimeError('service missing')
                if current[0]==state:
                    return current
                if state==4 and current[0]==1:
                    raise RuntimeError(f'service refused startup: {current}')
                time.sleep(.25)
            raise RuntimeError('SCM state deadline exceeded')
        # Private child directories belong to the service. The disposable VM
        # is discarded without taking ownership or widening their ACLs.
        tmp=tempfile.mkdtemp(prefix='BastionScmLab-',dir=os.environ['ProgramData'])
        root=Path(tmp).resolve()
        command(acl,str(root),'/inheritance:r','/grant:r',
                '*S-1-5-32-544:(OI)(CI)F','*S-1-5-18:(OI)(CI)F')
        shutil.copytree(stage,root/'packages')
        host=root/'scm_endpoint_persistent_host.py'
        shutil.copyfile(Path(__file__).with_name(host.name),host)
        data=root/'data'
        data.mkdir()
        def image(mode):
            return subprocess.list2cmdline([sys._base_executable,'-I','-B',str(host),mode,name,sid,str(data)])
        original=descriptor()
        self.assertNotIn(sid,original)
        # A single read ACE (mask 1), no clear/write or privilege grants.
        # Preserve all other descriptor fields and restore the initial value.
        add_read=(
            "$ErrorActionPreference='Stop'; "
            "$d=[System.Security.AccessControl.CommonSecurityDescriptor]::new("
            "$false,$false,(Get-WinEvent -ListLog Security).SecurityDescriptor); "
            "if (-not $d.IsDiscretionaryAclCanonical) { throw 'noncanonical ACL' }; "
            "$sid=[System.Security.Principal.SecurityIdentifier]::new('"+sid+"'); "
            "$d.DiscretionaryAcl.AddAccess("
            "[System.Security.AccessControl.AccessControlType]::Allow,$sid,1,"
            "[System.Security.AccessControl.InheritanceFlags]::None,"
            "[System.Security.AccessControl.PropagationFlags]::None); "
            "$d.GetSddlForm([System.Security.AccessControl.AccessControlSections]::All)"
        )
        updated=powershell(add_read)
        self.assertIn(sid,updated)
        self.assertIsNone(query())
        command(sc,'create',name,'binPath=',image('provision'),'start=','demand','type=','own',
                'obj=','NT SERVICE\\'+name)
        try:
            command(acl,str(root),'/grant:r','*'+sid+':(OI)(CI)RX','/T')
            command(acl,str(data),'/grant:r','*'+sid+':(OI)(CI)M')
            command(eventlog,'sl','Security','/ca:'+updated)
            # Verify exact explicit read ACE for our isolated SID.
            mask=powershell(
                "$ErrorActionPreference='Stop'; "
                "$d=[System.Security.AccessControl.RawSecurityDescriptor]::new("
                "(Get-WinEvent -ListLog Security).SecurityDescriptor); "
                "@($d.DiscretionaryAcl | Where-Object {$_.SecurityIdentifier.Value -eq '"
                +sid+"'}) | ForEach-Object { '{0}:{1}:{2}' -f $_.AceQualifier,$_.AccessMask,$_.AceFlags }"
            )
            self.assertEqual(mask,'AccessAllowed:1:None')
            print('ENDPOINT_SECURITY_READ_ACE=OK',flush=True)
            def cycle(mode,observe=False):
                command(sc,'config',name,'binPath=',image(mode))
                if observe:
                    (data/'reports.txt').write_text('',encoding='ascii')
                command(sc,'start',name)
                self.assertEqual(wait_for(4),(4,0,0))
                if observe:
                    deadline=time.monotonic()+90
                    while time.monotonic()<deadline:
                        rows=(data/'reports.txt').read_text(encoding='ascii').splitlines()
                        if sum(row.startswith('limited limited ') and row.split()[-1]
                               in ('verified','retained','unchanged') for row in rows)>=2:
                            break
                        self.assertEqual(query()[0],4)
                        time.sleep(.25)
                    else:
                        self.fail('periodic protected service observation unavailable')
                command(sc,'stop',name)
                self.assertEqual(wait_for(1),(1,0,0))

            cycle('provision')
            print('ENDPOINT_PERSISTENT_PROVISION=OK',flush=True)
            for i in range(2):
                cycle('service',observe=True)
                cycle('verify')
                print(f'ENDPOINT_PERSISTENT_RESTART_{i+1}=OK',flush=True)
            cycle('prepare_missing')
            command(sc,'config',name,'binPath=',image('service'))
            start=command(sc,'start',name,check=False)
            self.assertIn(start.returncode,(0,1066))
            self.assertIsNone(re.search(r'(?m)^\s*STATE\s*:\s*4\b',start.stdout))
            deadline=time.monotonic()+180
            while time.monotonic()<deadline:
                current=query()
                self.assertIsNotNone(current)
                self.assertIn(current[0],(1,2))
                if current[0]==1:
                    self.assertEqual(current,(1,1066,1))
                    break
                time.sleep(.25)
            else:
                self.fail('missing key refusal did not reach stopped')
            cycle('restore')
            print('ENDPOINT_PERSISTENT_MISSING_KEY_REFUSED=OK',flush=True)
        finally:
            try:
                current=query()
                if current is not None:
                    try:
                        if current[0]==2:
                            wait_for(4)
                        if query()[0]==4:
                            command(sc,'stop',name)
                        wait_for(1)
                    finally:
                        command(sc,'delete',name)
                deadline=time.monotonic()+30
                while query() is not None and time.monotonic()<deadline:
                    time.sleep(.25)
                self.assertIsNone(query())
            finally:
                command(eventlog,'sl','Security','/ca:'+original)
                self.assertEqual(descriptor(),original)
                print('ENDPOINT_SECURITY_ORIGINAL_ACL_RESTORED=OK',flush=True)
