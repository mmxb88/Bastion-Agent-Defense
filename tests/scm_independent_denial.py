"""Read-denial probe for a second disposable, non-admin SCM identity.

Does not read file contents or mutate protected data. A missing path is
NOT accepted as evidence of access denial. Invoke only against the
synthetic combined fixture after its owner has verified the inventory.
"""
import ctypes
import os
from pathlib import Path
import re
import sys

from bastion.windows_scm import run_scm
from bastion.windows_storage import current_sid


def denied(path):
    try:
        with path.open('rb'):
            pass
    except PermissionError as exc:
        return getattr(exc, 'winerror', None) == 5
    return False


def probe(name, sid, owner_sid, root):
    if sys.platform != 'win32' or os.name != 'nt':
        return False
    if not re.fullmatch(r'BastionScmLab[0-9a-f]{32}', name):
        return False
    if (sid == owner_sid or current_sid() != sid
            or not all(re.fullmatch(r'S-1-5-80-(?:[0-9]+-){4}[0-9]+', s)
                       for s in (sid, owner_sid))
            or ctypes.WinDLL('shell32').IsUserAnAdmin()):
        return False
    root = Path(root)
    if (not root.is_absolute() or root.resolve(strict=True) != root
            or root.name != 'data'
            or root.parent.parent != Path(os.environ['ProgramData']).resolve(strict=True)
            or not root.parent.name.startswith('BastionScmLab-')):
        return False
    # The staging harness grants access to the outer directory and a harmless
    # marker, but never to the protected state/secret roots.
    if not (root.parent / 'probe-marker').is_file():
        return False
    with (root.parent / 'probe-marker').open('rb') as f:
        if f.read(32) != b'Bastion SCM probe':
            return False
    from bastion.windows_admin import FILES
    targets = [root / 'state' / p for p in sorted(FILES)]
    targets.append(root / 'secret' / 'secret.dpapi')
    return all(denied(p) for p in targets)


def main():
    if len(sys.argv) != 5 or sys.platform != 'win32':
        return 2
    name, sid, owner_sid, root = sys.argv[1:]
    return run_scm(name, lambda: probe(name, sid, owner_sid, root), lambda: True)


if __name__ == '__main__':
    raise SystemExit(main())
