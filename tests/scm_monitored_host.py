"""Disposable V83 monitored SCM harness; separate from the actual product host."""
import ctypes
import hashlib
import os
from pathlib import Path
import re
import secrets
import subprocess
import sys


def main():
    if sys.platform != 'win32' or len(sys.argv) != 7:
        return 2
    mode, name, sid, raw_data, raw_port, pin = sys.argv[1:]
    if (mode not in ('provision', 'provision-child', 'service', 'monitored', 'snapshot', 'verify')
            or not re.fullmatch(r'BastionScmLab[0-9a-f]{32}', name)
            or not re.fullmatch(r'S-1-5-80-(?:[0-9]+-){4}[0-9]+', sid)):
        return 2
    data = Path(raw_data)
    here = Path(__file__).resolve().parent
    if (not data.is_absolute() or data.resolve(strict=True) != data
            or data != here / 'data'
            or here.parent != Path(os.environ['ProgramData']).resolve(strict=True)
            or not here.name.startswith('BastionScmLab-')):
        return 2
    sys.path.insert(0, str(here / 'packages'))
    sys.path.insert(0, str(here))
    from bastion.windows_storage import current_sid, create_root
    from bastion.windows_scm import run_scm
    from bastion.windows_evidence import _write, _private
    from bastion.windows_owner import user_as_default_owner
    from bastion.windows_remote_profile import provision
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

    def identity():
        return current_sid() == sid and not ctypes.WinDLL('shell32').IsUserAnAdmin()

    if mode == 'provision-child':
        if not identity():
            return 2
        from scm_combined_fixture import fixture
        fixture(name, sid, data)
        seed = secrets.token_bytes(32)
        with user_as_default_owner():
            provision(data / 'remote', sid, name, seed, (here / 'ca.pem').read_bytes())
            create_root(data / 'proof')
            # Public key only. This is a lab rendezvous file, not trust discovery.
            (data / 'client-public.hex').write_text(
                Ed25519PrivateKey.from_private_bytes(seed).public_key().public_bytes_raw().hex(),
                encoding='ascii')
        return 0

    if mode in ('service', 'monitored'):
        from bastion.windows_remote_host import main as host
        return host(['--name', name, '--sid', sid, '--state', str(data / 'state'),
                     '--secret-dir', str(data / 'secret'), '--witness-dir', str(data / 'remote'),
                     '--host', 'localhost', '--port', raw_port, '--witness-key', pin]
                    + (['--monitored'] if mode == 'monitored' else []))

    def admit():
        if not identity():
            return False
        if mode == 'provision':
            p = subprocess.run([sys.executable, '-I', '-B', str(Path(__file__).resolve()),
                                'provision-child', name, sid, str(data), raw_port, pin],
                               stdin=subprocess.DEVNULL, capture_output=True, timeout=135)
            return p.returncode == 0
        from bastion.windows_admin import _admit, _keys
        from bastion.windows_service_secret import provider
        from bastion.local_service import _components
        from bastion.demo import horizon
        from bastion.windows_evidence import locked

        state, proof = data / 'state', data / 'proof'
        with locked(state):
            _admit(state)
            keys = _keys(state, provider(data / 'secret', sid, name)())
            store, _, evidence = _components(state, keys)
            store.prepare(horizon(), allow_empty=False)
            evidence.verify()
            if store._anchor()[0] != 2:
                return False
        # The service is stopped, and this verification callback is the sole
        # cooperative writer. Include the lock and both credential directories.
        digest = hashlib.sha256()
        for directory in ('state', 'secret', 'remote'):
            for path in sorted((data / directory).iterdir()):
                _private(data / directory, path)
                digest.update((directory + '/' + path.name + '\0').encode('ascii'))
                digest.update(hashlib.sha256(path.read_bytes()).digest())
        record = digest.digest()
        if mode == 'snapshot':
            _write(proof, 'state.sha256', record)
            return True
        _private(proof, proof / 'state.sha256')
        return (proof / 'state.sha256').read_bytes() == record

    return run_scm(name, admit, lambda: True)


if __name__ == '__main__':
    raise SystemExit(main())
