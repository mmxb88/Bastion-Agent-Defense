"""Actual encrypted persistent Linux service with explicit active admission."""
import json
from pathlib import Path
import select
import signal
import subprocess
import sys
import tempfile
import unittest
from urllib.parse import urlsplit
from bastion.demo import request, wait_for
from bastion.local_service import initialize, existing, locked, verify_state

PASSWORD = b'synthetic-v83-local-test-passphrase'


@unittest.skipUnless(sys.platform == 'linux', 'native Linux persistent service')
class ActiveLocalTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name).resolve() / 'state'

    def provision(self):
        initialize(self.root, password=PASSWORD)
        with locked(self.root):
            _, tokens, _, _, _, _, _ = existing(self.root, password=PASSWORD)
        return tokens

    def command(self, *options):
        return [sys.executable, '-W', 'error', '-m', 'bastion.local_service',
                'serve-active', str(self.root), *options]

    def start(self):
        p = subprocess.Popen(self.command('--passphrase-stdin'), stdin=subprocess.PIPE,
                             stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
        def cleanup():
            if p.poll() is None:
                p.kill()
            p.communicate(timeout=5)
        self.addCleanup(cleanup)
        p.stdin.write(PASSWORD.decode('ascii') + '\n')
        p.stdin.flush()
        self.assertTrue(select.select([p.stdout], [], [], 10)[0])
        info = json.loads(p.stdout.readline())
        self.assertEqual(info['admission'], 'active')
        url = urlsplit(info['url'])
        self.assertEqual(url.hostname, '127.0.0.1')
        return p, url.port

    def stop(self, p):
        p.send_signal(signal.SIGINT)
        return p.communicate(timeout=15)

    def test_clean_encrypted_active_service_and_restart(self):
        tokens = self.provision()
        for _ in range(2):
            p, port = self.start()
            # Concurrent health checks can deliberately refuse admission.
            wait_for(lambda: request(port, tokens['allowed']) == 200)
            wait_for(lambda: request(port, tokens['contained']) == 403)
            wait_for(lambda: request(port) == 403)
            out, err = self.stop(p)
            self.assertEqual(p.returncode, 0, err)
            self.assertTrue(json.loads(out)['clean_shutdown'])
        self.assertTrue(verify_state(self.root, password=PASSWORD)['verified'])

    def test_fault_refuses_requests_and_clean_shutdown_claim(self):
        tokens = self.provision()
        p, port = self.start()
        wait_for(lambda: request(port, tokens['allowed']) == 200)
        config = self.root / 'config.json'
        original = config.read_bytes()
        config.write_bytes(original + b' ')
        # Keep the change until the active monitor and/or request gate observes it.
        wait_for(lambda: request(port, tokens['allowed']) == 503)
        # Wait beyond a monitor interval; avoid confusing temporary checking
        # refusal with a latched integrity fault.
        import time
        time.sleep(.6)
        config.write_bytes(original)
        self.assertEqual(request(port, tokens['allowed']), 503)
        out, err = self.stop(p)
        self.assertEqual(p.returncode, 2, err)
        self.assertNotIn('clean_shutdown', out)
        self.assertTrue(verify_state(self.root, password=PASSWORD)['verified'])

    def test_legacy_profile_refused(self):
        initialize(self.root, legacy=True)
        before = {p.name: p.read_bytes() for p in self.root.iterdir()}
        result = subprocess.run(self.command('--legacy-plaintext'),
                                capture_output=True, text=True, timeout=10)
        self.assertEqual(result.returncode, 2)
        self.assertEqual({p.name: p.read_bytes() for p in self.root.iterdir()}, before)

    def test_no_implicit_provisioning(self):
        result = subprocess.run(self.command('--passphrase-stdin'),
                                input=PASSWORD.decode('ascii')+'\n',
                                capture_output=True, text=True, timeout=10)
        self.assertEqual(result.returncode, 2)
        self.assertFalse(self.root.exists())
