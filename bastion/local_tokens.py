"""Offline lifecycle for sample bearer tokens; no remote administration."""
import json
import os
import secrets
from types import SimpleNamespace
from .containment import Scope
from .demo import ASSET
from .local_admin import ADMIN_KEYS, CAPACITY, components
from .credential_vault import open_credentials, MAX_ENVELOPE
from .vault_maintenance import _stage, _matching, _sync_directory
from .token_binding import commitment, verify_binding


def token_operation(root,password,operation,actor,*,external_witness=None):
    from .local_service import locked, existing, _read, horizon, _validate_credentials
    if actor not in ('allowed','contained') or operation not in ('token-status','token-show','token-renew','token-revoke'):
        raise ValueError('invalid token operation')
    with locked(root):
        keys,tokens,_,_,store,_,_=existing(root,password=password,external_witness=external_witness)
        if not all(k in keys for k in ADMIN_KEYS):
            raise ValueError('administration not provisioned')
        store.prepare(horizon(),allow_empty=False)
        journal,checkpoint,_=components(root,keys,external_witness=external_witness)
        current=tokens[actor]
        if operation=='token-status':
            return dict(actor=actor,active=current is not None,audit_records=checkpoint.read()[0])
        if operation=='token-show':
            if current is None: raise ValueError('token revoked')
            return current
        if operation=='token-revoke' and current is None:
            return dict(actor=actor,active=False,changed=False,audit_records=checkpoint.read()[0])
        if checkpoint.read()[0]>CAPACITY-2:
            raise ValueError('administrative audit capacity')
        target=root/'credentials.vault'
        raw=json.loads(open_credentials(_read(target,MAX_ENVELOPE),password))
        if operation=='token-renew':
            forbidden={v.hex() for v in keys.values()} | set(tokens.values())
            new=secrets.token_hex(32)
            if new in forbidden: raise RuntimeError('random credential collision')
        else:
            new=None
        raw['tokens'][actor]=new
        plain=json.dumps(raw,separators=(',',':')).encode('ascii')
        _validate_credentials(root,plain,check_token_binding=False,external_witness=external_witness)
        # Record intent before the vault can change. No secret appears in audit.
        cmd=SimpleNamespace(operation=operation+'-v68',scope=Scope(ASSET,actor))
        fingerprint=commitment(keys,raw['tokens'])
        journal._record(cmd,'intent:'+fingerprint)
        # Any interrupted intent blocks normal startup. Never silently repair.
        staged=_stage(root,plain,password)
        os.replace(staged,target)
        _sync_directory(root)
        _matching(target,plain,password)
        journal._record(cmd,'result:'+fingerprint+':'+('renewed' if new is not None else 'revoked'))
        if not verify_binding(journal,checkpoint,keys,raw['tokens']):
            raise RuntimeError('token binding missing')
        return dict(actor=actor,active=new is not None,changed=True,audit_records=checkpoint.read()[0])
