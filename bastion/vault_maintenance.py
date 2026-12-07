"""Explicit offline vault maintenance, under the trusted owner's exclusive lock."""
import os
import hmac
from .credential_vault import seal_credentials, open_credentials, validate_password, MAX_ENVELOPE
from .local_service import locked, _read, _write, _validate_credentials, horizon


def _sync_directory(root):
    fd=os.open(root,os.O_RDONLY|os.O_DIRECTORY)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def _validate_state(root,plain,*,external_witness=None):
    _,_,_,_,store,_,journal=_validate_credentials(root,plain,external_witness=external_witness)
    store.prepare(horizon(),allow_empty=False)
    journal.verify()


def _matching(path,plain,password):
    if not hmac.compare_digest(open_credentials(_read(path,MAX_ENVELOPE),password),plain):
        raise ValueError('credential maintenance mismatch')


def _stage(root,plain,password):
    pending=root/'credentials.pending'
    if not os.path.lexists(pending):
        _write(pending,seal_credentials(plain,password))
        _sync_directory(root)
    _matching(pending,plain,password)
    return pending


def migrate(root,password):
    validate_password(password)
    with locked(root):
        source=root/'credentials.json'
        target=root/'credentials.vault'
        pending=root/'credentials.pending'
        plain=_read(source,8192)
        _validate_state(root,plain)
        if os.path.lexists(target):
            if os.path.lexists(pending):
                raise ValueError('ambiguous maintenance state')
            # Resume only after exact encrypted/legacy payload agreement.
            _matching(target,plain,password)
        else:
            staged=_stage(root,plain,password)
            os.replace(staged,target)
        # Commit encrypted directory entry before removing the legacy name.
        _sync_directory(root)
        _matching(target,plain,password)
        source.unlink()
        _sync_directory(root)
    return dict(migrated=True,credential_mode='encrypted',keys_changed=False)


def rekey(root,old,new,*,external_witness=None):
    validate_password(old)
    validate_password(new)
    if hmac.compare_digest(old,new):
        raise ValueError('new passphrase must differ')
    with locked(root):
        if os.path.lexists(root/'credentials.json'):
            raise ValueError('legacy or ambiguous state')
        target=root/'credentials.vault'
        plain=open_credentials(_read(target,MAX_ENVELOPE),old)
        _validate_state(root,plain,external_witness=external_witness)
        staged=_stage(root,plain,new)
        os.replace(staged,target)
        _sync_directory(root)
        _matching(target,plain,new)
    return dict(rekeyed=True,credential_mode='encrypted',keys_changed=False)
