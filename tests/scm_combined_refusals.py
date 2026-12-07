"""Additional refusal checks for the disposable V81 virtual-account fixture.

Not imported by the product host. Run only after clean combined core cycles,
with no other process using the synthetic state.
"""
import ctypes
import hashlib
import os
from pathlib import Path
import re
import sys


def verify_refusals(name, sid, data):
    if sys.platform != 'win32' or os.name != 'nt':
        raise RuntimeError('native Windows required')
    if not re.fullmatch(r'BastionScmLab[0-9a-f]{32}', name):
        raise ValueError('disposable lab name required')
    if not re.fullmatch(r'S-1-5-80-(?:[0-9]+-){4}[0-9]+', sid):
        raise ValueError('virtual service SID required')
    data = Path(data)
    if (not data.is_absolute() or data.resolve(strict=True) != data
            or data.name != 'data'
            or data.parent.parent != Path(os.environ['ProgramData']).resolve(strict=True)
            or not data.parent.name.startswith('BastionScmLab-')
            or {p.name for p in data.iterdir()} != {'state', 'secret'}):
        raise ValueError('unexpected synthetic data root')

    from bastion.windows_storage import current_sid
    from bastion.windows_admin import _admit, _keys
    from bastion.audit import AuditError
    from bastion.checkpoint_store import CheckpointStore
    from bastion.local_admin import STREAM
    from bastion.demo import INSTANCE
    from bastion.windows_service_secret import provider
    from bastion.service_core import CoreLease, open_windows_core

    if current_sid() != sid or ctypes.WinDLL('shell32').IsUserAnAdmin():
        raise ValueError('dedicated unprivileged identity required')
    state = data / 'state'
    secret = data / 'secret'
    _admit(state)

    def snapshot():
        values = {}
        for folder in (state, secret):
            for path in sorted(folder.iterdir()):
                if not path.is_file() or path.is_symlink():
                    raise ValueError('unexpected fixture entry')
                with path.open('rb') as f:
                    values[(folder.name, path.name)] = hashlib.file_digest(f, 'sha256').hexdigest()
        return values

    def refuse(read, expected=(OSError, ValueError)):
        lease = CoreLease(lambda: open_windows_core(state, sid, read))
        try:
            lease.admit()
        except expected:
            return
        # An unexpected admission is a failure, never a clean publication.
        lease.shutdown()
        raise RuntimeError('invalid state was admitted')

    good = provider(secret, sid, name)
    original = snapshot()
    refuse(provider(secret, sid, name + 'Wrong'))
    if snapshot() != original:
        raise RuntimeError('wrong secret binding altered state')

    # Missing DPAPI file while its protected directory still exists.
    blob = secret / 'secret.dpapi'
    held_blob = data / 'held-secret.dpapi'
    if held_blob.exists():
        raise ValueError('unexpected held secret')
    blob.rename(held_blob)
    try:
        missing = snapshot()
        refuse(good, ValueError)
        if snapshot() != missing:
            raise RuntimeError('missing DPAPI secret altered state')
    finally:
        if blob.exists():
            raise RuntimeError('unexpected replacement secret; preserve both')
        held_blob.rename(blob)
    if snapshot() != original:
        raise RuntimeError('missing-secret fixture was not preserved')

    # Temporarily remove a synthetic administrative witness from inventory.
    # Restore the exact file even when the test fails.
    witness = state / 'admin-witness'
    held = data / 'held-admin-witness'
    if held.exists():
        raise ValueError('unexpected held witness')
    witness.rename(held)
    try:
        missing = snapshot()
        refuse(good)
        if snapshot() != missing:
            raise RuntimeError('missing witness altered state')
    finally:
        # Never overwrite a witness unexpectedly created during admission.
        if witness.exists():
            raise RuntimeError('unexpected replacement witness; preserve both')
        held.rename(witness)
    if snapshot() != original:
        raise RuntimeError('fixture was not preserved')

    # Authentic but divergent synthetic checkpoint: only the witness is
    # advanced in this disposable fixture. Both independent MACs remain valid.
    keys = _keys(state, good())
    checkpoint = CheckpointStore(witness, keys['admin-witness'],
                                 instance=INSTANCE, stream=STREAM)
    previous = checkpoint.read()
    original_witness = witness.read_bytes()
    if not checkpoint.advance(previous, (previous[0] + 1,
                              hashlib.sha256(b'isolated V81 test').digest())):
        raise RuntimeError('synthetic witness transition refused')
    divergent = snapshot()
    try:
        refuse(good, AuditError)
        if snapshot() != divergent:
            raise RuntimeError('divergent witness altered state')
    finally:
        # Restore only the exact known synthetic fixture. Preserve unexpected
        # mutations for diagnosis rather than overwriting them.
        if snapshot() != divergent:
            raise RuntimeError('divergent fixture changed; preserve evidence')
        with witness.open('r+b') as f:
            f.write(original_witness)
            f.truncate()
            f.flush()
            os.fsync(f.fileno())
    if snapshot() != original:
        raise RuntimeError('divergent-witness fixture was not preserved')

    # Residual SQLite sidecar: inventory gate must refuse without repair.
    sidecar = state / 'history-journal'
    with sidecar.open('xb') as f:
        f.write(b'synthetic residual sidecar')
    try:
        pending = snapshot()
        refuse(good)
        if snapshot() != pending:
            raise RuntimeError('residual sidecar altered state')
    finally:
        if sidecar.is_file() and sidecar.read_bytes() == b'synthetic residual sidecar':
            sidecar.unlink()
    if snapshot() != original:
        raise RuntimeError('fixture was not preserved after sidecar check')
    return True
