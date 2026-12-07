"""Cooperative writer exclusion under a disposable virtual service identity.

Run only inside the combined SCM laboratory, against its synthetic state.
No product listener, token modification, repair or external process access.
"""
import ctypes
import errno
import os
from pathlib import Path
import re
import subprocess
import sys
import traceback


def _scope(name, sid, data):
    if sys.platform != 'win32' or os.name != 'nt':
        raise RuntimeError('native Windows required')
    if not re.fullmatch(r'BastionScmLab[0-9a-f]{32}', name):
        raise ValueError('disposable lab service required')
    if not re.fullmatch(r'S-1-5-80-(?:[0-9]+-){4}[0-9]+', sid):
        raise ValueError('dedicated virtual SID required')
    data = Path(data)
    here = Path(__file__).resolve().parent
    if (not data.is_absolute() or data.resolve(strict=True) != data
            or data.name != 'data' or data.parent != here
            or here.parent != Path(os.environ['ProgramData']).resolve(strict=True)
            or not here.name.startswith('BastionScmLab-')
            or {p.name for p in data.iterdir()} != {'state', 'secret'}):
        raise ValueError('unexpected synthetic fixture')
    from bastion.windows_storage import current_sid
    if current_sid() != sid or ctypes.WinDLL('shell32').IsUserAnAdmin():
        raise ValueError('dedicated unprivileged service required')
    return data


def _child(name, sid, data):
    data = _scope(name, sid, data)
    from bastion.windows_evidence import locked
    try:
        with locked(data / 'state'):
            pass
    except OSError as exc:
        # A permissions error elsewhere must not count as lock contention.
        last = traceback.extract_tb(exc.__traceback__)[-1]
        if (exc.errno in (errno.EACCES, errno.EAGAIN, errno.EDEADLK)
                and Path(last.filename).name == 'windows_evidence.py'
                and last.name == 'locked'
                and 'msvcrt.locking' in (last.line or '')
                and 'LK_NBLCK' in (last.line or '')):
            return 17
        raise
    return 0


def verify_contention(name, sid, data):
    data = _scope(name, sid, data)
    from bastion.service_core import CoreLease, open_windows_core
    from bastion.windows_service_secret import provider
    from bastion.windows_admin import _admit
    state = data / 'state'

    def contender(expected):
        p = subprocess.run([sys.executable, '-I', '-B', str(Path(__file__).resolve()),
                            name, sid, str(data)], stdin=subprocess.DEVNULL,
                           capture_output=True, timeout=30)
        if p.returncode != expected:
            raise RuntimeError('unexpected isolated contender result')

    _admit(state)
    contender(0)  # positive control under the same SID
    lease = CoreLease(lambda: open_windows_core(
        state, sid, provider(data / 'secret', sid, name)))
    if lease.admit() is not True:
        raise RuntimeError('core admission refused')
    try:
        contender(17)
    finally:
        # Normal final verification publishes exactly one generation.
        if lease.shutdown() is not True:
            raise RuntimeError('core shutdown uncertain')
    contender(0)  # confirm release, not merely an ACL denial
    _admit(state)
    return True


if __name__ == '__main__':
    if len(sys.argv) != 4:
        raise SystemExit(2)
    sys.path.insert(0, str(Path(__file__).resolve().parent / 'packages'))
    raise SystemExit(_child(*sys.argv[1:]))
