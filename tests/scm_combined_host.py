"""Disposable combined SCM qualification entry; separate from product host."""
import ctypes
import os
from pathlib import Path
import re
import subprocess
import sys


def main():
    if sys.platform != 'win32' or len(sys.argv) != 5:
        return 2
    mode, name, sid, raw_data = sys.argv[1:]
    if mode not in ('provision', 'service', 'verify', 'verify4', 'verify5', 'refusals', 'sidecars', 'contention', 'prepare_missing', 'service_missing', 'check_missing') or not re.fullmatch(r'BastionScmLab[0-9a-f]{32}', name):
        return 2
    data = Path(raw_data)
    here = Path(__file__).resolve().parent
    if (not data.is_absolute() or data.resolve(strict=True) != data
            or data.name != 'data' or data.parent != here
            or here.parent != Path(os.environ['ProgramData']).resolve(strict=True)
            or not here.name.startswith('BastionScmLab-')):
        return 2
    sys.path.insert(0, str(here / 'packages'))
    from bastion.windows_storage import current_sid
    from bastion.windows_scm import run_scm
    if mode in ('service', 'service_missing'):
        # The actual product host: no bootstrap, fallback or token mutation.
        from bastion.windows_service_host import main as host
        return host(['--name', name, '--sid', sid, '--state', str(data / 'state'),
                     '--secret-dir', str(data / ('empty-secret' if mode == 'service_missing' else 'secret'))])

    def admit():
        if current_sid() != sid or not sid.startswith('S-1-5-80-') or ctypes.WinDLL('shell32').IsUserAnAdmin():
            return False
        if mode == 'provision':
            # Token-owner changes, if needed, remain in the separate child.
            p = subprocess.run([sys.executable, '-I', '-B', str(here / 'scm_combined_fixture.py'),
                                '--name', name, '--sid', sid, '--data', str(data)],
                               stdin=subprocess.DEVNULL, capture_output=True, timeout=105)
            return p.returncode == 0
        if mode == 'refusals':
            sys.path.insert(0, str(here))
            from scm_combined_refusals import verify_refusals
            return verify_refusals(name, sid, data)
        if mode == 'sidecars':
            sys.path.insert(0, str(here))
            from scm_sidecar_ownership import verify_sidecars
            return verify_sidecars(name, sid, data)
        if mode == 'contention':
            sys.path.insert(0, str(here))
            from scm_writer_contention import verify_contention
            return verify_contention(name, sid, data)
        if mode in ('prepare_missing', 'check_missing'):
            sys.path.insert(0, str(here))
            from scm_missing_secret_fixture import check_missing_secret_fixture
            return check_missing_secret_fixture(name, sid, data, prepare=mode == 'prepare_missing')
        from bastion.windows_service_secret import provider
        from bastion.windows_admin import _admit, _keys
        from bastion.windows_evidence import locked
        from bastion.local_service import _components
        from bastion.demo import horizon
        state = data / 'state'
        with locked(state):
            _admit(state)
            keys = _keys(state, provider(data / 'secret', sid, name)())
            store, _, evidence = _components(state, keys)
            store.prepare(horizon(), allow_empty=False)
            evidence.verify()
            # An interrupted idle service must not publish a clean-stop
            # generation. Only the subsequent clean stop advances it.
            return store._anchor()[0] == {'verify': 3, 'verify4': 4, 'verify5': 5}[mode]

    return run_scm(name, admit, lambda: True)


if __name__ == '__main__':
    raise SystemExit(main())
