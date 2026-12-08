import json
import os
from pathlib import Path
import select
import signal
import subprocess
import sys
import tempfile
import unittest
from bastion.systemd_service import read_credential,CREDENTIAL
from bastion.local_service import initialize,verify_state
from bastion.demo import request

PASSWORD=b'synthetic-v71-strong-passphrase'

@unittest.skipUnless(sys.platform=='linux','Linux credential adapter')
class CredentialTests(unittest.TestCase):
    def setUp(self):
        tmp=tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root=Path(tmp.name)
        self.creds=self.root/'creds'
        self.creds.mkdir(mode=0o700)
        self.file=self.creds/CREDENTIAL

    def write(self,data):
        if self.file.exists(): self.file.chmod(0o600)
        self.file.write_bytes(data)
        self.file.chmod(0o400)

    def test_read_single_line(self):
        self.write(PASSWORD+b'\n')
        self.assertEqual(read_credential(str(self.creds)),PASSWORD)

    def test_no_terminator(self):
        self.write(PASSWORD)
        self.assertEqual(read_credential(str(self.creds)),PASSWORD)

    def test_invalid_lines(self):
        for data in (b'short',PASSWORD+b'\nsecond',PASSWORD+b'\x00',b'a'*1026):
            self.write(data)
            with self.assertRaises(ValueError): read_credential(str(self.creds))

    def test_permissions(self):
        self.write(PASSWORD)
        self.file.chmod(0o644)
        with self.assertRaises(ValueError): read_credential(str(self.creds))

    def test_symlink_and_fifo_refused(self):
        other=self.root/'other'
        other.write_bytes(PASSWORD)
        self.file.symlink_to(other)
        with self.assertRaises(OSError): read_credential(str(self.creds))
        self.file.unlink()
        os.mkfifo(self.file,0o600)
        with self.assertRaises(ValueError): read_credential(str(self.creds))

    def test_missing_and_relative(self):
        with self.assertRaises(ValueError): read_credential(None)
        with self.assertRaises(ValueError): read_credential('relative')
        with self.assertRaises(OSError): read_credential(str(self.creds))

    @unittest.skipIf(sys.platform!='linux' or os.getuid()==0,'requires non-root runner')
    def test_real_adapter_process(self):
        self.write(PASSWORD)
        state=self.root/'state'
        initialize(state,password=PASSWORD,supervised=True)
        env=dict(os.environ,CREDENTIALS_DIRECTORY=str(self.creds))
        p=subprocess.Popen([sys.executable,'-W','error','-m','bastion.systemd_service',str(state)],
                           env=env,stdin=subprocess.DEVNULL,stdout=subprocess.PIPE,stderr=subprocess.PIPE)
        try:
            self.assertTrue(select.select([p.stdout],[],[],20)[0])
            line=p.stdout.readline()
            self.assertTrue(line)
            started=json.loads(line)
            self.assertEqual(started['status'],'started')
            self.assertNotIn(PASSWORD,line)
            self.assertEqual(request(started['port']),403)
            p.send_signal(signal.SIGTERM)
            out,err=p.communicate(timeout=20)
            self.assertEqual(p.returncode,0,err)
            self.assertEqual(json.loads(out)['status'],'stopped')
            self.assertNotIn(PASSWORD,out+err)
            self.assertTrue(verify_state(state,password=PASSWORD)['verified'])
        finally:
            if p.poll() is None: p.terminate()
            try: p.communicate(timeout=20)
            except subprocess.TimeoutExpired: p.kill(); p.communicate(timeout=5)

    @unittest.skipIf(sys.platform!='linux' or os.getuid()==0,'requires non-root runner')
    def test_wrong_secret_no_child(self):
        self.write(b'synthetic-wrong-passphrase')
        state=self.root/'state'
        initialize(state,password=PASSWORD,supervised=True)
        before={p.name:p.read_bytes() for p in state.iterdir()}
        p=subprocess.run([sys.executable,'-m','bastion.systemd_service',str(state)],
                         env=dict(os.environ,CREDENTIALS_DIRECTORY=str(self.creds)),
                         stdin=subprocess.DEVNULL,capture_output=True,timeout=15)
        self.assertEqual(p.returncode,2)
        self.assertEqual(p.stdout,b'')
        self.assertEqual({p.name:p.read_bytes() for p in state.iterdir()},before)
