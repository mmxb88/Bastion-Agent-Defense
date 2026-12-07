import json
import os
import signal
import subprocess
import sys
import unittest
from urllib.parse import urlsplit
from bastion.demo import request


class DemoTests(unittest.TestCase):
    def test_default_self_test(self):
        run=subprocess.run([sys.executable,'-W','error','-m','bastion.demo'],
                           capture_output=True,text=True,timeout=20,check=True)
        report=json.loads(run.stdout)
        self.assertEqual(report['http'],dict(allowed=200,contained=403,unauthenticated=403,spoofed=403))
        self.assertEqual(report['encrypted_records'],1)
        self.assertTrue(report['checkpoints_match'])
        self.assertTrue(report['clean_shutdown'])
        self.assertNotIn('tokens',report)
        self.assertEqual(report['context_health'],'healthy')

    def test_no_bind_override(self):
        run=subprocess.run([sys.executable,'-m','bastion.demo','--host','0.0.0.0'],
                           capture_output=True,text=True,timeout=5)
        self.assertEqual(run.returncode,2)

    def test_foreground_service(self):
        # POSIX foreground interrupt semantics; no public listener.
        if os.name!='posix':
            self.skipTest('POSIX signal fixture')
        import select
        p=subprocess.Popen([sys.executable,'-W','error','-m','bastion.demo','--serve'],
                           stdout=subprocess.PIPE,stderr=subprocess.PIPE,text=True)
        try:
            if not select.select([p.stdout],[],[],10)[0]:
                self.fail('demo startup timeout')
            config=json.loads(p.stdout.readline())
            url=urlsplit(config['url'])
            self.assertEqual(url.hostname,'127.0.0.1')
            self.assertEqual(request(url.port,config['tokens']['allowed']),200)
            self.assertEqual(request(url.port,config['tokens']['contained']),403)
            self.assertEqual(request(url.port),403)
            p.send_signal(signal.SIGINT)
            out,err=p.communicate(timeout=10)
            self.assertEqual(p.returncode,0,err)
            self.assertTrue(json.loads(out)['clean_shutdown'])
        finally:
            if p.poll() is None: p.kill()
            p.communicate(timeout=5)
