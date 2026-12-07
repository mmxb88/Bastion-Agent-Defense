"""Disposable native Windows diagnostic; not a persistent state security policy."""
import argparse
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
from .demo import self_test

_PROBE = """
import errno
import msvcrt
import sys
with open(sys.argv[1], 'r+b', buffering=0) as f:
    f.seek(0)
    try:
        msvcrt.locking(f.fileno(), msvcrt.LK_NBLCK, 1)
    except OSError as exc:
        if exc.errno not in (errno.EACCES, errno.EAGAIN, errno.EDEADLK):
            raise
        raise SystemExit(3)
    try:
        pass
    finally:
        f.seek(0)
        msvcrt.locking(f.fileno(), msvcrt.LK_UNLCK, 1)
"""


def lock_diagnostic():
    if sys.platform!='win32' or os.name!='nt':
        raise ValueError('native Windows required')
    import msvcrt
    with tempfile.TemporaryDirectory(prefix='bastion-lock-check-') as tmp:
        path=Path(tmp)/'probe.lock'
        path.write_bytes(b'0')
        def probe():
            result=subprocess.run([sys.executable,'-I','-c',_PROBE,str(path)],
                                  stdin=subprocess.DEVNULL,capture_output=True,timeout=10)
            return result.returncode
        with path.open('r+b',buffering=0) as f:
            f.seek(0)
            msvcrt.locking(f.fileno(),msvcrt.LK_NBLCK,1)
            try:
                if probe()!=3: raise RuntimeError('exclusive lock not observed')
            finally:
                f.seek(0)
                msvcrt.locking(f.fileno(),msvcrt.LK_UNLCK,1)
        if probe()!=0: raise RuntimeError('lock not available after release')
    return dict(concurrent_child='refused',after_release='acquired',scope='temporary-byte-range')


def main(argv=None):
    p=argparse.ArgumentParser(description='Disposable Windows compatibility check (no persistent state)')
    p.parse_args(argv)
    try:
        lock=lock_diagnostic()
        demo=self_test()
        print(json.dumps(dict(platform='win32',lock=lock,demo=demo,
                              persistent_service='unsupported',acl_qualified=False),sort_keys=True),flush=True)
    except (OSError,ValueError,RuntimeError,subprocess.TimeoutExpired):
        print('Bastion Windows diagnostic refused or failed',file=sys.stderr)
        return 2
    return 0


if __name__=='__main__':
    raise SystemExit(main())
