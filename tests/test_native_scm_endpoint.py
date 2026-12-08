"""Explicit disposable Windows SCM lab; no installation on user hosts."""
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
                     and os.environ.get('BASTION_SCM_ENDPOINT')=='1',
                     'explicit disposable Windows CI opt-in required')
class NativeEndpointScmTests(unittest.TestCase):
    def test_native_service_observes_retains_and_stops_on_anchor_loss(self):
        from bastion.audit import Audit
        from bastion.checkpoint_store import CheckpointStore
        from bastion.endpoint_journal import EndpointJournal
        stage=Path(os.environ['BASTION_SCM_STAGE']).resolve(strict=True)
        name='BastionScmLab'+uuid.uuid4().hex
        system=Path(os.environ['SystemRoot'])/'System32'
        sc,acl=str(system/'sc.exe'),str(system/'icacls.exe')
        ids=set(re.findall(r'S-1-5-80-(?:\d+-){4}\d+',command(sc,'showsid',name).stdout))
        self.assertEqual(len(ids),1)
        sid=ids.pop()
        def query():
            p=command(sc,'query',name,check=False)
            if p.returncode==1060:
                return None
            if p.returncode:
                raise RuntimeError('SCM query failed')
            matches=[re.search(r'(?m)^\s*'+field+r'\s*:\s*(\d+)',p.stdout)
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
            host=root/'scm_endpoint_host.py'
            shutil.copyfile(Path(__file__).with_name(host.name),host)
            data=root/'data'
            data.mkdir()
            image=subprocess.list2cmdline([sys._base_executable,'-I','-B',str(host),name,sid,str(data)])
            self.assertIsNone(query())
            command(sc,'create',name,'binPath=',image,'start=','demand','type=','own',
                    'obj=','NT SERVICE\\'+name)
            try:
                command(acl,str(root),'/grant:r','*'+sid+':(OI)(CI)RX','/T')
                command(acl,str(data),'/grant:r','*'+sid+':(OI)(CI)M')
                command(sc,'start',name)
                self.assertEqual(wait_for(4),(4,0,0))
                deadline=time.monotonic()+60
                log=data/'reports.txt'
                while time.monotonic()<deadline:
                    try:
                        rows=log.read_text(encoding='ascii').splitlines()
                    except OSError:
                        rows=[]
                    if 'healthy urgent_review retained' in rows and 'healthy urgent_review unchanged' in rows:
                        break
                    self.assertEqual(query()[0],4)
                    time.sleep(.25)
                else:
                    self.fail('periodic retained alert not observed')
                # Read the persisted summary from separately reopened fixture objects.
                anchor=CheckpointStore(data/'anchor.db',b'b'*32,instance='lab',stream='endpoint')
                journal=EndpointJournal(Audit(data/'audit.db',b'a'*32,stream='endpoint'),
                                        anchor.read,anchor.advance,asset='lab')
                retained=journal.latest()
                self.assertEqual((retained.sequence,retained.priority),(1,'urgent_review'))
                print('ENDPOINT_SCM_NATIVE_RETAINED=OK',flush=True)
                # Remove only the disposable test anchor. No host-wide changes.
                (data/'anchor.db').replace(data/'anchor.saved')
                self.assertEqual(wait_for(1),(1,1066,1))
                self.assertFalse((data/'anchor.db').exists())
                self.assertIn('degraded urgent_review unavailable',log.read_text(encoding='ascii').splitlines())
                restored=CheckpointStore(data/'anchor.saved',b'b'*32,instance='lab',stream='endpoint')
                self.assertEqual(EndpointJournal(Audit(data/'audit.db',b'a'*32,stream='endpoint'),
                                restored.read,restored.advance,asset='lab').latest(),retained)
                print('ENDPOINT_SCM_ANCHOR_LOSS_PRESERVED=OK',flush=True)
            finally:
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
                print('ENDPOINT_SCM_REMOVED=OK',flush=True)
