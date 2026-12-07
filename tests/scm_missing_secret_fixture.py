"""Test-only fixture for actual SCM refusal on an empty DPAPI directory.

The service owner creates and checks the empty directory. The runner
never opens private files. No valid secret is moved, replaced or deleted.
"""
import ctypes
import hashlib
import json
import os
from pathlib import Path
import re
import sys


def check_missing_secret_fixture(name, sid, data, *, prepare):
    if sys.platform != 'win32' or os.name != 'nt':
        raise RuntimeError('native Windows required')
    if not re.fullmatch(r'BastionScmLab[0-9a-f]{32}', name):
        raise ValueError('disposable service required')
    data = Path(data)
    here = Path(__file__).resolve().parent
    if (not data.is_absolute() or data.resolve(strict=True) != data
            or data.name != 'data' or data.parent != here
            or here.parent != Path(os.environ['ProgramData']).resolve(strict=True)
            or not here.name.startswith('BastionScmLab-')):
        raise ValueError('unexpected fixture root')
    from bastion.windows_storage import current_sid, create_root, check_root
    from bastion.windows_evidence import _private, _write
    from bastion.windows_admin import _admit
    from bastion.windows_service_secret import provider
    if (not re.fullmatch(r'S-1-5-80-(?:[0-9]+-){4}[0-9]+', sid)
            or current_sid() != sid or ctypes.WinDLL('shell32').IsUserAnAdmin()):
        raise ValueError('unexpected service identity')
    state, secret = data / 'state', data / 'secret'
    empty, proof = data / 'empty-secret', data / 'scm-refusal-proof'
    expected = {'state', 'secret'} if prepare else {
        'state', 'secret', 'empty-secret', 'scm-refusal-proof'}
    if {p.name for p in data.iterdir()} != expected:
        raise ValueError('unexpected fixture inventory')
    _admit(state)
    check_root(secret)
    provider(secret, sid, name)()  # validate the untouched original credential
    manifest = {}
    for folder in (state, secret):
        for p in sorted(folder.iterdir()):
            _private(folder, p)
            with p.open('rb') as f:
                manifest[folder.name + '/' + p.name] = hashlib.file_digest(f, 'sha256').hexdigest()
    raw = json.dumps(manifest, sort_keys=True, separators=(',', ':')).encode('ascii')
    if prepare:
        create_root(empty)
        create_root(proof)
        _write(proof, 'manifest', raw)
    else:
        check_root(empty)
        check_root(proof)
        if any(empty.iterdir()) or {p.name for p in proof.iterdir()} != {'manifest'}:
            raise RuntimeError('unexpected files after refusal; preserve fixture')
        _private(proof, proof / 'manifest')
        if (proof / 'manifest').read_bytes() != raw:
            raise RuntimeError('original protected bytes changed')
        (proof / 'manifest').unlink()
        proof.rmdir()
        empty.rmdir()
    return True
