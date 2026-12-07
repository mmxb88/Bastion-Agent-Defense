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

from ctypes import wintypes


def denied(path):
    # Use the native error code; Python's CRT open may expose only errno.
    kernel = ctypes.WinDLL('kernel32', use_last_error=True)
    create = kernel.CreateFileW
    create.argtypes = [wintypes.LPCWSTR, wintypes.DWORD, wintypes.DWORD,
                       ctypes.c_void_p, wintypes.DWORD, wintypes.DWORD, wintypes.HANDLE]
    create.restype = wintypes.HANDLE
    close = kernel.CloseHandle
    close.argtypes = [wintypes.HANDLE]
    close.restype = wintypes.BOOL
    handle = create(str(path), 0x80000000, 7, None, 3, 0x80, None)
    if handle == ctypes.c_void_p(-1).value:
        return ctypes.get_last_error() == 5
    if not close(handle):
        raise OSError('probe handle close failed')
    return False


def probe(name, sid, owner_sid, root):
    if sys.platform != 'win32' or os.name != 'nt':
        return False
    if not re.fullmatch(r'BastionScmLab[0-9a-f]{32}', name):
        return False
    from bastion.windows_storage import current_sid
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
    sys.path.insert(0, str(Path(__file__).resolve().parent / 'packages'))
    from bastion.windows_scm import run_scm
    return run_scm(name, lambda: probe(name, sid, owner_sid, root), lambda: True)


if __name__ == '__main__':
    raise SystemExit(main())
