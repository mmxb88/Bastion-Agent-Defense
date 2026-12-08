"""Offline administration of the two synthetic local sample identities."""
import os
import secrets
import sqlite3
from contextlib import closing
from time import time
from .admin import Admin, Command, Credential, authenticate
from .admin_journal import AdminJournal
from .audit import Audit
from .checkpoint_store import CheckpointStore
from .witness import WitnessedCheckpoint
from .replay import ReplayStore
from .containment import Scope
from .demo import INSTANCE, ASSET
from .external_checkpoint import EXTERNAL_KEY, ExternalCheckpoint, external_path

ADMIN_KEYS=('admin-command','admin-audit','admin-primary','admin-witness')
ADMIN_FILES=('admin-audit','admin-primary','admin-witness','admin-replay')
CAPACITY=4096
STREAM='local-admin-v66'


def components(root,keys,*,initialize=False,external_witness=None,windows_lab=False):
    return _components(root, keys, initialize=initialize, external_witness=external_witness,
                       windows_lab=windows_lab, remote=None)


def remote_components(root, keys, remote, *, windows_lab=False):
    """Explicit mandatory remote admission of existing administrative state.

    Trusted caller must retain the required profile and pinned witness key
    independently of restorable state. No provisioning, migration or fallback.
    """
    from .remote_witness_client import WitnessClient
    if (type(remote) is not WitnessClient or remote._instance != INSTANCE
            or remote._stream != STREAM or EXTERNAL_KEY in keys):
        raise ValueError('invalid required remote witness')
    return _components(root, keys, initialize=False, external_witness=None,
                       windows_lab=windows_lab, remote=remote)


def _components(root,keys,*,initialize,external_witness,windows_lab,remote):
    from .local_service import _check
    if type(windows_lab) is not bool:
        raise ValueError('invalid storage profile')
    if windows_lab:
        from .windows_acl import _native
        from .windows_storage import check_root
        from .windows_evidence import _private
        _native()
        if external_witness is not None:
            raise ValueError('external Windows witness not qualified')
        check_root(root)
        def _check(path):
            _private(root,path)
    if (EXTERNAL_KEY in keys)!=(external_witness is not None):
        raise ValueError('external checkpoint requirement mismatch')
    path=external_path(root,external_witness,initialize=initialize) if external_witness is not None else None
    if initialize:
        fd=os.open(root/'admin-audit',os.O_CREAT|os.O_EXCL|os.O_WRONLY,0o600)
        os.close(fd)
    else:
        for name in ADMIN_FILES: _check(root/name)
        # Audit historically creates a table on open. Refuse missing schema first.
        with closing(sqlite3.connect((root/'admin-audit').as_uri()+'?mode=ro',uri=True)) as db:
            db.execute('SELECT seq,payload,tag FROM audit LIMIT 0')
    audit=Audit(root/'admin-audit',keys['admin-audit'],stream=STREAM,capacity=CAPACITY)
    p=CheckpointStore(root/'admin-primary',keys['admin-primary'],instance=INSTANCE,stream=STREAM,initialize=initialize)
    w=CheckpointStore(root/'admin-witness',keys['admin-witness'],instance=INSTANCE,stream=STREAM,initialize=initialize)
    checkpoint=WitnessedCheckpoint(p,w)
    if path is not None:
        ext=CheckpointStore(path,keys[EXTERNAL_KEY],instance=INSTANCE,stream=STREAM,initialize=initialize)
        checkpoint=ExternalCheckpoint(checkpoint,ext)
    if remote is not None:
        from .remote_checkpoint import RemoteCheckpoint
        checkpoint = RemoteCheckpoint(checkpoint, remote)
    replay=ReplayStore(root/'admin-replay',audience=INSTANCE,capacity=CAPACITY,initialize=initialize)
    journal=AdminJournal(audit,checkpoint.read,checkpoint.advance)
    return journal,checkpoint,replay


def administer(root,password,operation,actor,*,ttl=None,revision=None,external_witness=None):
    from .local_service import locked, existing, horizon
    if actor not in ('allowed','contained'):
        raise ValueError('unknown local sample actor')
    if operation=='contain':
        if type(ttl) is not int or not 1<=ttl<=300 or revision is not None:
            raise ValueError('TTL must be 1–300 seconds')
    elif operation=='release':
        if type(revision) is not int or not 1<=revision<2**53 or ttl is not None:
            raise ValueError('exact revision required')
    elif operation=='status':
        if ttl is not None or revision is not None:
            raise ValueError('unexpected status arguments')
    else:
        raise ValueError('unknown administration operation')
    with locked(root):
        keys,_,_,_,store,backend,_=existing(root,password=password,external_witness=external_witness)
        if not all(k in keys for k in ADMIN_KEYS):
            raise ValueError('administration not provisioned')
        store.prepare(horizon(),allow_empty=False)
        journal,checkpoint,replay=components(root,keys,external_witness=external_witness)
        scope=Scope(ASSET,actor)
        if operation=='status':
            result=backend.check(scope)
        else:
            if checkpoint.read()[0]>CAPACITY-2:
                raise ValueError('administrative audit capacity')
            credential=Credential(keys['admin-command'],frozenset({ASSET}),frozenset({'approve','revoke'}))
            admin=Admin(backend,{'local-admin':credential},audience=INSTANCE,capacity=CAPACITY,
                        replay_store=replay,journal=journal)
            now=int(time())
            cmd=Command('local-admin',INSTANCE,secrets.token_hex(32),
                        'approve' if operation=='contain' else 'revoke',scope,
                        now,now+30,ttl if operation=='contain' else revision)
            result=admin.execute(cmd,authenticate(cmd,credential.secret))
        # An uncertain operation must never be advertised as a successful change.
        if result.status in ('audit_uncertain','audit_unavailable','unavailable'):
            raise RuntimeError(result.status)
        return dict(operation=operation,actor=actor,status=result.status,revision=result.revision,
                    expires=result.expires,audit_records=checkpoint.read()[0])
