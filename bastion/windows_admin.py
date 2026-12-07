"""Synthetic offline Windows administration candidate; no service or real actors."""
import argparse
import json
from pathlib import Path
import secrets
import sys
from time import time

from .admin import Admin, Command, Credential, authenticate
from .containment import Scope
from .credential_vault import MAX_ENVELOPE, open_credentials, seal_credentials, validate_password
from .demo import ASSET, INSTANCE, horizon
from .local_admin import ADMIN_FILES, ADMIN_KEYS, CAPACITY, components
from .local_service import _components, _password
from .windows_acl import _native
from .windows_core import FILES as CORE_FILES, KEYS as CORE_KEYS
from .windows_evidence import _private, _write, locked
from .windows_owner import user_as_default_owner
from .windows_storage import check_root, create_root

FILES = CORE_FILES | frozenset(ADMIN_FILES)
KEYS = CORE_KEYS + ADMIN_KEYS


def _admit(root):
    check_root(root)
    if {p.name for p in root.iterdir()} != FILES:
        raise ValueError('missing, unexpected or pending admin state')
    for name in sorted(FILES):
        _private(root, root / name)
    if (root / 'lock').stat().st_size != 1:
        raise ValueError('invalid lock')


def _keys(root, password):
    with (root / 'credentials.vault').open('rb') as f:
        raw = json.loads(open_credentials(f.read(MAX_ENVELOPE + 1), password))
    if type(raw) is not dict or set(raw) != set(KEYS):
        raise ValueError('invalid admin vault')
    if any(type(v) is not str or len(v) != 64 or
           any(c not in '0123456789abcdef' for c in v) for v in raw.values()):
        raise ValueError('invalid key')
    keys = {k: bytes.fromhex(v) for k, v in raw.items()}
    if len(set(keys.values())) != len(keys):
        raise ValueError('key reuse')
    return keys


def operation(root, password, action, actor='contained', value=None):
    _native()
    validate_password(password)
    if actor not in ('allowed', 'contained'):
        raise ValueError('unknown synthetic actor')
    if action in ('init', 'status'):
        if value is not None:
            raise ValueError('unexpected value')
    elif action == 'contain':
        if type(value) is not int or not 1 <= value <= 300:
            raise ValueError('invalid TTL')
    elif action == 'release':
        if type(value) is not int or not 1 <= value < 2**53:
            raise ValueError('invalid revision')
    else:
        raise ValueError('unknown action')
    root = Path(root).absolute()
    scope = Scope(ASSET, actor)
    with user_as_default_owner():
        if action == 'init':
            create_root(root)
            _write(root, 'lock', b'0')
        with locked(root):
            if action == 'init':
                keys = {name: secrets.token_bytes(32) for name in KEYS}
                if len(set(keys.values())) != len(keys):
                    raise ValueError('key reuse')
                store, backend, evidence = _components(root, keys, True)
                store.publish(horizon())
                journal, checkpoint, replay = components(root, keys, initialize=True, windows_lab=True)
                plain = json.dumps({k: v.hex() for k, v in keys.items()}).encode('ascii')
                _write(root, 'credentials.vault', seal_credentials(plain, password))
                _admit(root)
            else:
                _admit(root)
                keys = _keys(root, password)
                store, backend, evidence = _components(root, keys)
                journal, checkpoint, replay = components(root, keys, windows_lab=True)
            store.prepare(horizon(), allow_empty=False)
            evidence.verify()
            if action in ('init', 'status'):
                result = backend.check(scope)
            else:
                if checkpoint.read()[0] > CAPACITY - 2:
                    raise ValueError('audit capacity')
                credential = Credential(keys['admin-command'], frozenset({ASSET}),
                                        frozenset({'approve', 'revoke'}))
                admin = Admin(backend, {'local-admin': credential}, audience=INSTANCE,
                              capacity=CAPACITY, replay_store=replay, journal=journal)
                now = int(time())
                cmd = Command('local-admin', INSTANCE, secrets.token_hex(32),
                              'approve' if action == 'contain' else 'revoke',
                              scope, now, now + 30, value)
                result = admin.execute(cmd, authenticate(cmd, credential.secret))
            if result.status in ('audit_uncertain', 'audit_unavailable', 'unavailable'):
                raise RuntimeError('administration uncertain')
            _admit(root)
            return dict(scope='synthetic-windows-admin-lab', status=result.status,
                        revision=result.revision, audit_records=checkpoint.read()[0])


def main(argv=None):
    p = argparse.ArgumentParser(description='Synthetic offline Windows admin lab')
    p.add_argument('action', choices=('init', 'status', 'contain', 'release'))
    p.add_argument('state', type=Path)
    p.add_argument('--actor', choices=('allowed', 'contained'), default='contained')
    p.add_argument('--value', type=int)
    p.add_argument('--passphrase-stdin', action='store_true')
    a = p.parse_args(argv)
    try:
        _native()
        password = _password(a.passphrase_stdin, a.action == 'init')
        print(json.dumps(operation(a.state, password, a.action, a.actor, a.value), sort_keys=True))
    except Exception:
        print('Windows admin lab refused or uncertain; do not reinitialize', file=sys.stderr)
        return 2
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
