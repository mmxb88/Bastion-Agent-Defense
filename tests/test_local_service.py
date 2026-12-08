import json
import os
from pathlib import Path
import select
import signal
import subprocess
import sys
import tempfile
import unittest
from urllib.parse import urlsplit
from bastion.demo import request

@unittest.skipUnless(sys.platform=='linux','Linux persistent sample')
class PersistentLocalTests(unittest.TestCase):
    def setUp(self):
        tmp=tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root=Path(tmp.name)/'state'

    def command(self,action,check=True):
        r=subprocess.run([sys.executable,'-W','error','-m','bastion.local_service',action,str(self.root),'--legacy-plaintext'],
                         capture_output=True,text=True,timeout=20)
        if check:
            self.assertEqual(r.returncode,0,r.stderr)
            return json.loads(r.stdout)
        return r

    def start(self):
        p=subprocess.Popen([sys.executable,'-W','error','-m','bastion.local_service','serve',str(self.root),'--legacy-plaintext'],
                           stdout=subprocess.PIPE,stderr=subprocess.PIPE,text=True)
        def cleanup():
            if p.poll() is None: p.kill()
            p.communicate(timeout=5)
        self.addCleanup(cleanup)
        self.assertTrue(select.select([p.stdout],[],[],10)[0])
        return p,json.loads(p.stdout.readline())

    def stop(self,p):
        p.send_signal(signal.SIGINT)
        out,err=p.communicate(timeout=15)
        self.assertEqual(p.returncode,0,err)
        self.assertTrue(json.loads(out)['clean_shutdown'])

    def test_real_restart_and_retention(self):
        self.command('init')
        first=self.command('exercise')
        self.assertEqual(first['records'],1)
        self.assertEqual(first['http'],dict(allowed=200,contained=403,unauthenticated=403))
        second=self.command('exercise')
        self.assertEqual(second['records'],2)
        self.assertGreaterEqual(second['restored'],1)
        p,info=self.start()
        self.assertEqual(info['records'],2)
        url=urlsplit(info['url'])
        self.assertEqual(url.hostname,'127.0.0.1')
        tokens=json.loads((self.root/'credentials.json').read_bytes())['tokens']
        self.assertEqual(request(url.port,tokens['allowed']),200)
        self.assertEqual(request(url.port,tokens['contained']),403)
        self.stop(p)
        self.assertEqual(self.command('verify')['records'],2)

    def test_exclusive_state_lock(self):
        self.command('init')
        p,_=self.start()
        self.assertEqual(self.command('verify',False).returncode,2)
        self.assertEqual(self.command('exercise',False).returncode,2)
        self.stop(p)
        self.assertTrue(self.command('verify')['verified'])

    def test_no_reinitialize(self):
        self.command('init')
        before=(self.root/'credentials.json').read_bytes()
        self.assertEqual(self.command('init',False).returncode,2)
        self.assertEqual((self.root/'credentials.json').read_bytes(),before)

    def test_missing_witness_no_recreate(self):
        self.command('init')
        (self.root/'witness').unlink()
        self.assertEqual(self.command('serve',False).returncode,2)
        self.assertFalse((self.root/'witness').exists())

    def test_tampered_config(self):
        self.command('init')
        p=self.root/'config.json'
        p.write_bytes(p.read_bytes()+b' ')
        self.assertEqual(self.command('serve',False).returncode,2)

    def test_insecure_credentials_refused(self):
        self.command('init')
        os.chmod(self.root/'credentials.json',0o644)
        self.assertEqual(self.command('verify',False).returncode,2)

    def test_symlink_refused(self):
        self.command('init')
        p=self.root/'credentials.json'
        p.rename(self.root/'original')
        p.symlink_to(self.root/'original')
        self.assertEqual(self.command('verify',False).returncode,2)

    def test_no_implicit_creation(self):
        self.assertEqual(self.command('serve',False).returncode,2)
        self.assertFalse(self.root.exists())

    def test_cooperative_signal_during_request(self):
        # Interrupt a partially received request, not a request handler or
        # database transaction. The listener must finish and drain normally.
        import socket
        self.command('init')
        p, info = self.start()
        port = urlsplit(info['url']).port
        with socket.create_connection(('127.0.0.1',port),timeout=3) as conn:
            conn.sendall(b'GET / HTTP/1.0\r\n')
            # Readiness is published only after the cooperative handler is installed.
            p.send_signal(signal.SIGINT)
            conn.sendall(b'\r\n')
        out, err = p.communicate(timeout=15)
        self.assertEqual(p.returncode,0,err)
        self.assertTrue(json.loads(out)['clean_shutdown'])
        self.assertTrue(self.command('verify')['verified'])
