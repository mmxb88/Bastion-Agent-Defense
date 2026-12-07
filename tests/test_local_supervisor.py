import json
import os
from pathlib import Path
import select
import signal
import subprocess
import sys
import tempfile
import unittest
from bastion.local_service import initialize,verify_state,existing,exercise
from bastion.local_supervisor_profile import stores
from bastion.demo import request

PASSWORD=b'synthetic-v70-long-passphrase'

@unittest.skipUnless(sys.platform=='linux','Linux foreground supervision')
class LocalSupervisorTests(unittest.TestCase):
    def setUp(self):
        tmp=tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root=Path(tmp.name)/'state'
        initialize(self.root,password=PASSWORD,supervised=True)

    def start(self):
        p=subprocess.Popen([sys.executable,'-W','error','-m','bastion.local_service','supervise',str(self.root),'--passphrase-stdin'],
                           stdin=subprocess.PIPE,stdout=subprocess.PIPE,stderr=subprocess.PIPE)
        p.stdin.write(PASSWORD+b'\n')
        p.stdin.flush()
        def cleanup():
            if p.poll() is None: p.terminate()
            try: p.wait(timeout=15)
            except subprocess.TimeoutExpired: p.kill(); p.wait(timeout=5)
            for stream in (p.stdin,p.stdout,p.stderr): stream.close()
        self.addCleanup(cleanup)
        return p

    def read(self,p):
        self.assertTrue(select.select([p.stdout],[],[],20)[0])
        line=p.stdout.readline()
        self.assertTrue(line,'missing supervisor report')
        return json.loads(line)

    def stop(self,p):
        p.send_signal(signal.SIGTERM)
        info=self.read(p)
        self.assertEqual(info['status'],'stopped')
        self.assertEqual(p.wait(timeout=15),0)

    def test_real_restart_and_budget_persistent(self):
        exercise(self.root,password=PASSWORD)
        p=self.start()
        first=self.read(p)
        self.assertEqual(first['status'],'started')
        self.assertEqual(request(first['port']),403)
        os.kill(first['pid'],signal.SIGKILL)
        second=self.read(p)
        self.assertEqual((second['status'],second['attempts']),('restarted',1))
        self.assertNotEqual(first['pid'],second['pid'])
        self.stop(p)
        self.assertEqual(verify_state(self.root,password=PASSWORD)['records'],1)
        p=self.start()
        self.assertEqual(self.read(p)['attempts'],1)
        self.stop(p)

    def test_bad_config_blocks_preflight(self):
        (self.root/'config.json').write_bytes(b'{}')
        p=self.start()
        self.assertEqual(p.wait(timeout=15),2)
        self.assertEqual(p.stdout.read(),b'')

    def test_persistent_latch_refuses(self):
        keys,*_=existing(self.root,password=PASSWORD)
        _,latch=stores(self.root,keys)
        latch.trip('preflight_rejected')
        p=self.start()
        report=self.read(p)
        self.assertEqual((report['status'],report['reason']),('blocked','preflight_rejected'))
        self.assertEqual(p.wait(timeout=15),2)

    def test_missing_supervisor_state_refuses(self):
        (self.root/'restart-budget').unlink()
        with self.assertRaises(OSError): verify_state(self.root,password=PASSWORD)

    def test_unprovisioned_profile_refuses(self):
        other=self.root.parent/'old'
        initialize(other,password=PASSWORD)
        r=subprocess.run([sys.executable,'-m','bastion.local_service','supervise',str(other),'--passphrase-stdin'],
                         input=PASSWORD+b'\n',capture_output=True,timeout=20)
        self.assertEqual(r.returncode,2)

    def test_normal_stop_no_restart_reservation(self):
        p=self.start()
        first=self.read(p)
        self.assertEqual(first['attempts'],0)
        self.stop(p)
        keys,*_=existing(self.root,password=PASSWORD)
        b,l=stores(self.root,keys)
        self.assertEqual(b.read(),0)
        self.assertIsNone(l.read())
