"""Candidate Windows persistent core admission lab; no listener or service.

Only synthetic identities and a newly created directory under a trusted
private parent. Dedicated process, cooperative writer, closed-state checks.
No claim of crash repair, live sidecar monitoring or hostile-owner protection.
"""
import argparse
import json
from pathlib import Path
import secrets
import sys

from .containment import Scope
from .credential_vault import MAX_ENVELOPE, open_credentials, seal_credentials, validate_password
from .demo import ASSET, horizon
from .local_service import KEY_NAMES, _components, _password
from .windows_acl import _native
from .windows_owner import user_as_default_owner
from .windows_storage import check_root, create_root
from .windows_evidence import _private, _write, locked

# The actual persistent core stores, not copies of the Windows evidence lab.
FILES = frozenset(('lock', 'credentials.vault', 'horizon-anchor', 'history',
                   'containment', 'primary', 'witness', 'journal'))
KEYS = tuple(KEY_NAMES)


def _check_tree(root):
    check_root(root)
    if {p.name for p in root.iterdir()} != FILES:
        raise ValueError('missing, unexpected or pending core file')
    for name in sorted(FILES):
        _private(root, root / name)
    if (root / 'lock').stat().st_size != 1:
        raise ValueError('invalid lock file')


def _read_keys(root, password):
    with (root / 'credentials.vault').open('rb') as f:
        plain = open_credentials(f.read(MAX_ENVELOPE + 1), password)
    raw = json.loads(plain)
    if type(raw) is not dict or set(raw) != set(KEYS):
        raise ValueError('invalid core vault')
    keys = {}
    for name, value in raw.items():
        if (type(value) is not str or len(value) != 64 or
                any(c not in '0123456789abcdef' for c in value)):
            raise ValueError('invalid core key')
        keys[name] = bytes.fromhex(value)
    if len(set(keys.values())) != len(keys):
        raise ValueError('key reuse')
    return keys


def _report(root, store, backend, journal):
    restored = store.prepare(horizon(), allow_empty=False)
    count = journal.verify()[0]
    if len(journal.records()) != count:
        raise ValueError('journal evidence mismatch')
    # Both results are checked; the containment can expire normally.
    allowed = backend.check(Scope(ASSET, 'allowed')).status
    contained = backend.check(Scope(ASSET, 'contained')).status
    if allowed != 'clear' or contained not in ('clear', 'contained'):
        raise ValueError('containment state unavailable')
    _check_tree(root)
    return dict(scope='synthetic-windows-core-lab', verified=True,
                restored=restored, records=count, allowed=allowed,
                contained=contained)


def operation(root, password, action):
    _native()
    validate_password(password)
    if action not in ('init', 'verify'):
        raise ValueError('unsupported core action')
    root = Path(root).absolute()
    with user_as_default_owner():
        if action == 'init':
            create_root(root)
            _write(root, 'lock', b'0')
            with locked(root):
                keys = {name: secrets.token_bytes(32) for name in KEYS}
                if len(set(keys.values())) != len(keys):
                    raise RuntimeError('key collision')
                store, backend, journal = _components(root, keys, True)
                store.publish(horizon())
                if backend.approve(Scope(ASSET, 'contained'), 300,
                                   approval_id='synthetic-windows-core').status != 'contained':
                    raise RuntimeError('synthetic containment failed')
                data = json.dumps({k: v.hex() for k, v in keys.items()}).encode('ascii')
                _write(root, 'credentials.vault', seal_credentials(data, password))
                return _report(root, store, backend, journal)
        with locked(root):
            _check_tree(root)
            keys = _read_keys(root, password)
            return _report(root, *_components(root, keys))


def main(argv=None):
    parser = argparse.ArgumentParser(description='Synthetic Windows core admission lab')
    parser.add_argument('action', choices=('init', 'verify'))
    parser.add_argument('state', type=Path)
    parser.add_argument('--passphrase-stdin', action='store_true')
    args = parser.parse_args(argv)
    try:
        _native()
        password = _password(args.passphrase_stdin, args.action == 'init')
        print(json.dumps(operation(args.state, password, args.action), sort_keys=True))
    except Exception:
        print('Windows core lab refused or uncertain; do not reinitialize', file=sys.stderr)
        return 2
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
