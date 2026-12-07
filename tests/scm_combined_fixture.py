"""Synthetic provisioning child for a disposable combined SCM qualification.

Not a production installer. The ordinary service host never calls this.
Run under the test service's dedicated identity in a separate process.
"""
import argparse
import ctypes
import os
from pathlib import Path
import re
import secrets
import sys


def fixture(name, sid, root):
    if sys.platform != 'win32' or os.name != 'nt':
        raise RuntimeError('native Windows required')
    if not re.fullmatch(r'BastionScmLab[0-9a-f]{32}', name):
        raise ValueError('disposable lab name required')
    if not re.fullmatch(r'S-1-5-80-(?:[0-9]+-){4}[0-9]+', sid):
        raise ValueError('virtual service SID required')
    root = Path(root)
    base = Path(os.environ['ProgramData']).resolve(strict=True)
    if (not root.is_absolute() or root.resolve(strict=True) != root
            or root.name != 'data' or root.parent.parent != base
            or not root.parent.name.startswith('BastionScmLab-')
            or not root.is_dir() or any(root.iterdir())):
        raise ValueError('new empty disposable data root required')
    from bastion.windows_storage import current_sid
    if current_sid() != sid or ctypes.WinDLL('shell32').IsUserAnAdmin():
        raise ValueError('dedicated unprivileged identity required')

    from bastion.windows_admin import operation
    from bastion.windows_service_secret import provision, provider
    from bastion.windows_owner import user_as_default_owner

    # Generated inside the isolated child. No password travels in arguments,
    # environment, output or plaintext storage. No repair or reinitialization.
    password = secrets.token_hex(32).encode('ascii')
    operation(root / 'state', password, 'init')
    with user_as_default_owner():
        provision(root / 'secret', sid, name, password)
        if provider(root / 'secret', sid, name)() != password:
            raise RuntimeError('synthetic provisioning verification failed')
    del password


def main(argv=None):
    p = argparse.ArgumentParser(description='Disposable SCM synthetic fixture only')
    p.add_argument('--name', required=True)
    p.add_argument('--sid', required=True)
    p.add_argument('--data', type=Path, required=True)
    a = p.parse_args(argv)
    try:
        # A read-only staging directory contains the exact candidate and
        # dependencies; a separate data directory contains the fixture.
        sys.path.insert(0, str(Path(__file__).resolve().parent / 'packages'))
        fixture(a.name, a.sid, a.data)
        return 0
    except Exception:
        return 2


if __name__ == '__main__':
    raise SystemExit(main())
