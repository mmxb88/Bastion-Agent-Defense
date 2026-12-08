"""Disposable opt-in Windows VM only. No audit-policy change or log clearing."""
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
                     and os.environ.get('BASTION_SCM_ENDPOINT_SECURITY')=='1',
                     'explicit disposable Windows CI opt-in required')
class NativeEndpointSecurityScmTests(unittest.TestCase):
    def test_read_only_security_channel_under_dedicated_identity(self):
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
        def wait_for(state,timeout=90):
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
        with tempfile.TemporaryDirectory(prefix='BastionScmLab-',dir=os.environ['ProgramData']) as tmp:
            root=Path(tmp).resolve()
            command(acl,str(root),'/inheritance:r','/grant:r',
                    '*S-1-5-32-544:(OI)(CI)F','*S-1-5-18:(OI)(CI)F')
            shutil.copytree(stage,root/'packages')
            host=root/'scm_endpoint_security_host.py'
            shutil.copyfile(Path(__file__).with_name(host.name),host)
            data=root/'data'
            data.mkdir()
            image=subprocess.list2cmdline([sys._base_executable,'-I','-B',str(host),name,sid,str(data)])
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
            command(sc,'create',name,'binPath=',image,'start=','demand','type=','own',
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
                command(sc,'start',name)
                self.assertEqual(wait_for(4),(4,0,0))
                deadline=time.monotonic()+60
                while time.monotonic()<deadline:
                    try:
                        rows=(data/'reports.txt').read_text(encoding='ascii').splitlines()
                        count=(data/'count.txt').read_text(encoding='ascii').split()
                    except OSError:
                        rows,count=[],[]
                    ready=[row for row in rows if row.startswith('limited limited ')
                           and row.split()[-1] in ('verified','retained','unchanged')]
                    if len(ready)>=2 and len(count)==2:
                        break
                    self.assertEqual(query()[0],4)
                    time.sleep(.25)
                else:
                    self.fail('periodic Security metadata observation not demonstrated')
                self.assertEqual(count[0],'ok')
                self.assertIn(int(count[1]),range(1,9))
                print('ENDPOINT_SECURITY_METADATA_COUNT='+count[1],flush=True)
                print('ENDPOINT_SECURITY_PERIODIC_READ=OK',flush=True)
                command(sc,'stop',name)
                self.assertEqual(wait_for(1),(1,0,0))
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
