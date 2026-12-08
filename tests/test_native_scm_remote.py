"""Native SCM, dedicated virtual identity, real loopback TLS witness."""
import datetime
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tempfile
import threading
import time
import unittest
import uuid
from test_native_scm_smoke import command


@unittest.skipUnless(sys.platform == 'win32' and os.environ.get('GITHUB_ACTIONS') == 'true'
                     and os.environ.get('BASTION_SCM_REMOTE') == '1',
                     'explicit disposable Windows CI opt-in required')
class RemoteScmTests(unittest.TestCase):
    def test_remote_required_service_cycle_and_outage_refusal(self):
        stage = Path(os.environ['BASTION_SCM_STAGE']).resolve(strict=True)
        sys.path.insert(0, str(stage))
        self.addCleanup(sys.path.remove, str(stage))
        from cryptography import x509
        from cryptography.hazmat.primitives import serialization
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey
        from cryptography.x509.oid import NameOID
        from bastion.remote_witness_server import WitnessHTTPServer
        from bastion.remote_witness_store import WitnessStore
        from bastion.demo import INSTANCE
        from bastion.local_admin import STREAM

        name = 'BastionScmLab' + uuid.uuid4().hex
        system = Path(os.environ['SystemRoot']) / 'System32'
        sc, acl = str(system / 'sc.exe'), str(system / 'icacls.exe')
        ids = re.findall(r'S-1-5-80-(?:\d+-){4}\d+', command(sc, 'showsid', name).stdout)
        self.assertEqual(len(set(ids)), 1)
        sid = ids[0]
        root = Path(tempfile.mkdtemp(prefix='BastionScmLab-', dir=os.environ['ProgramData'])).resolve()
        command(acl, str(root), '/inheritance:r', '/grant:r',
                '*S-1-5-32-544:(OI)(CI)F', '*S-1-5-18:(OI)(CI)F')
        data = root / 'data'
        data.mkdir()
        shutil.copytree(stage, root / 'packages')
        for filename in ('scm_remote_host.py', 'scm_combined_fixture.py'):
            shutil.copyfile(Path(__file__).with_name(filename), root / filename)

        # The witness private keys and database remain outside the service tree.
        with tempfile.TemporaryDirectory(prefix='BastionWitness-') as tmp:
            witness_root = Path(tmp).resolve()
            command(acl, str(witness_root), '/inheritance:r', '/grant:r',
                    '*S-1-5-32-544:(OI)(CI)F', '*S-1-5-18:(OI)(CI)F')
            signer, tls_key = Ed25519PrivateKey.generate(), Ed25519PrivateKey.generate()
            pin = signer.public_key().public_bytes_raw().hex()
            subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, 'localhost')])
            now = datetime.datetime.now(datetime.timezone.utc)
            cert = (x509.CertificateBuilder().subject_name(subject).issuer_name(subject)
                    .public_key(tls_key.public_key()).serial_number(x509.random_serial_number())
                    .not_valid_before(now - datetime.timedelta(minutes=1))
                    .not_valid_after(now + datetime.timedelta(hours=1))
                    .add_extension(x509.SubjectAlternativeName([x509.DNSName('localhost')]), critical=False)
                    .add_extension(x509.BasicConstraints(ca=True, path_length=0), critical=True)
                    .sign(tls_key, algorithm=None))
            ca = cert.public_bytes(serialization.Encoding.PEM)
            (root / 'ca.pem').write_bytes(ca)
            certfile, keyfile = witness_root / 'cert.pem', witness_root / 'tls.pem'
            certfile.write_bytes(ca)
            keyfile.write_bytes(tls_key.private_bytes(serialization.Encoding.PEM,
                                serialization.PrivateFormat.PKCS8, serialization.NoEncryption()))

            def query():
                p = command(sc, 'query', name, check=False)
                if p.returncode == 1060:
                    return None
                if p.returncode:
                    raise RuntimeError('SCM query failed')
                values = [re.search(r'(?m)^\s*' + key + r'\s*:\s*(\d+)', p.stdout)
                          for key in ('STATE', 'WIN32_EXIT_CODE', 'SERVICE_EXIT_CODE')]
                if not all(values):
                    raise RuntimeError('SCM status unavailable')
                return tuple(int(v.group(1)) for v in values)

            def wait_for(target):
                deadline = time.monotonic() + 180
                while time.monotonic() < deadline:
                    current = query()
                    if current is None:
                        raise RuntimeError('test service missing')
                    if current[0] == target:
                        return current
                    if target == 4 and current[0] == 1:
                        raise RuntimeError(f'service refused startup: {current}')
                    time.sleep(.5)
                raise RuntimeError('SCM state not reached')

            def image(mode, port=1):
                return subprocess.list2cmdline([sys._base_executable, '-I', '-B',
                        str(root / 'scm_remote_host.py'), mode, name, sid, str(data), str(port), pin])

            def cycle(mode, port=1):
                command(sc, 'config', name, 'binPath=', image(mode, port))
                command(sc, 'start', name)
                self.assertEqual(wait_for(4), (4, 0, 0))
                command(sc, 'stop', name)
                self.assertEqual(wait_for(1), (1, 0, 0))

            self.assertIsNone(query())
            command(sc, 'create', name, 'binPath=', image('provision'), 'start=', 'demand',
                    'type=', 'own', 'obj=', 'NT SERVICE\\' + name)
            try:
                command(acl, str(root), '/grant:r', '*' + sid + ':(OI)(CI)RX', '/T')
                command(acl, str(data), '/grant:r', '*' + sid + ':(OI)(CI)M')
                cycle('provision')
                raw = (data / 'client-public.hex').read_text(encoding='ascii')
                self.assertRegex(raw, r'\A[0-9a-f]{64}\Z')
                store = WitnessStore(witness_root / 'witness.db', instance=INSTANCE,
                    stream=STREAM, client_key=Ed25519PublicKey.from_public_bytes(bytes.fromhex(raw)),
                    witness_key=signer, initialize=True)
                print('REMOTE_SCM_PROVISION=OK', flush=True)
                # The quota counter resets every minute. Count only successfully
                # authenticated requests in a separate test-only cumulative log.
                from bastion.remote_witness_protocol import verify_response
                authenticated = []
                original_handle = store.handle
                observation_lock = threading.Lock()

                def observe(request, signature):
                    response, tag = original_handle(request, signature)
                    status, cp = verify_response(request, response, tag, signer.public_key())
                    with observation_lock:
                        authenticated.append((request.nonce, status, cp))
                    return response, tag

                def observations():
                    with observation_lock:
                        return tuple(authenticated)

                store.handle = observe
                with WitnessHTTPServer(store, certfile=certfile, keyfile=keyfile) as server:
                    port = server.server_port
                    thread = threading.Thread(target=server.serve_forever, kwargs={'poll_interval': .02})
                    thread.start()
                    try:
                        command(sc, 'config', name, 'binPath=', image('service', port))
                        command(sc, 'start', name)
                        self.assertEqual(wait_for(4), (4, 0, 0))
                        startup = observations()
                        # RemoteCheckpoint and AdminJournal each read once;
                        # two admission verifications therefore require four reads.
                        self.assertEqual(len(startup), 4)
                        command(sc, 'stop', name)
                        self.assertEqual(wait_for(1), (1, 0, 0))
                        total = observations()
                        self.assertEqual(len(total), 8)
                        self.assertEqual(total[:4], startup)
                        self.assertEqual(len({nonce for nonce, _, _ in total}), 8)
                        self.assertTrue(all(status == 'read' and cp == (0, bytes(32))
                                            for _, status, cp in total))
                        print('REMOTE_SCM_AUTHENTICATED_READS=4_START_4_STOP', flush=True)
                    finally:
                        server.shutdown()
                        thread.join(5)
                        self.assertFalse(thread.is_alive())
                print('REMOTE_SCM_TLS_CYCLE=OK', flush=True)
                cycle('snapshot')
                command(sc, 'config', name, 'binPath=', image('service', port))
                start = command(sc, 'start', name, check=False)
                self.assertIn(start.returncode, (0, 1066))
                self.assertIsNone(re.search(r'(?m)^\s*STATE\s*:\s*4\b', start.stdout))
                deadline = time.monotonic() + 180
                while time.monotonic() < deadline:
                    current = query()
                    self.assertIsNotNone(current)
                    self.assertIn(current[0], (1, 2))
                    if current[0] == 1:
                        self.assertEqual(current, (1, 1066, 1))
                        break
                    time.sleep(.25)
                else:
                    self.fail('unavailable witness did not reach failed STOPPED')
                cycle('verify')
                print('REMOTE_SCM_OUTAGE_REFUSED_PRESERVED=OK', flush=True)
            finally:
                current = query()
                if current is not None:
                    try:
                        if current[0] == 2:
                            wait_for(4)
                        if query()[0] == 4:
                            command(sc, 'stop', name)
                        wait_for(1)
                    finally:
                        command(sc, 'delete', name)
                deadline = time.monotonic() + 30
                while query() is not None and time.monotonic() < deadline:
                    time.sleep(.5)
                self.assertIsNone(query())
            print('REMOTE_SCM_SERVICE_REMOVED=OK', flush=True)
        # Protected synthetic service-owned data is left to disposable VM teardown.
