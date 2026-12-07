"""Persistent synthetic evidence lab on native Windows; not a service.

Trusted private parent and cooperative single writer required.
Invoke in a dedicated process, not an existing multithreaded application.
"""
import argparse
from contextlib import contextmanager
import json
import os
from pathlib import Path
import secrets
import sys
from time import time
from .windows_acl import _native
from .windows_storage import create_root,check_root,check_child
from .windows_owner import user_as_default_owner
from .credential_vault import validate_password,seal_credentials,open_credentials,MAX_ENVELOPE
from .checkpoint_store import CheckpointStore
from .context_journal import ContextJournal
from .context_review import ContextClaim,ContextIssuer,ContextVerifier,sign_context
from .correlation import Event
from .local_service import _password

INSTANCE='windows-lab'
STREAM='context-journal-witnessed-rotating'
KEYS=('primary','witness','journal','epoch0','epoch1','issuer','telemetry')
FILES=frozenset(('lock','credentials.vault','primary','witness','journal'))

def _private(root,path):
    if not check_child(root,path): raise ValueError('storage owner mismatch')

def _write(root,name,data):
    path=root/name
    with path.open('xb') as f:
        _private(root,path)
        f.write(data)
        f.flush()
        os.fsync(f.fileno())

def _check_tree(root):
    check_root(root)
    if {p.name for p in root.iterdir()}!=FILES:
        raise ValueError('missing, unexpected or pending state file')
    for name in sorted(FILES):
        _private(root,root/name)
    if (root/'lock').stat().st_size!=1:
        raise ValueError('invalid lock file')

@contextmanager
def locked(root):
    _native()
    import msvcrt
    root=Path(root).absolute()
    _private(root,root/'lock')
    with (root/'lock').open('r+b',buffering=0) as f:
        if os.fstat(f.fileno()).st_size!=1: raise ValueError('invalid lock size')
        f.seek(0)
        msvcrt.locking(f.fileno(),msvcrt.LK_NBLCK,1)
        try:
            yield
        finally:
            f.seek(0)
            msvcrt.locking(f.fileno(),msvcrt.LK_UNLCK,1)

def _journal(root,keys,initialize=False):
    p=CheckpointStore(root/'primary',keys['primary'],instance=INSTANCE,stream=STREAM,initialize=initialize)
    w=CheckpointStore(root/'witness',keys['witness'],instance=INSTANCE,stream=STREAM,initialize=initialize)
    j=ContextJournal(root/'journal',keys['journal'],p,witness=w,
                     rotation_keys=(keys['epoch0'],keys['epoch1']),initialize=initialize)
    return j

def _keys(root,password):
    with (root/'credentials.vault').open('rb') as f:
        raw=json.loads(open_credentials(f.read(MAX_ENVELOPE+1),password))
    if type(raw) is not dict or set(raw)!=set(KEYS):
        raise ValueError('invalid vault structure')
    if any(type(v) is not str or len(v)!=64 or any(c not in '0123456789abcdef' for c in v) for v in raw.values()):
        raise ValueError('invalid vault key')
    keys={k:bytes.fromhex(v) for k,v in raw.items()}
    if len(set(keys.values()))!=len(keys): raise ValueError('key reuse')
    return keys

def operation(root,password,action):
    _native()
    validate_password(password)
    root=Path(root).absolute()
    if action not in ('init','append','verify'): raise ValueError('unknown lab action')
    with user_as_default_owner():
        if action=='init':
            create_root(root)
            _write(root,'lock',b'0')
            with locked(root):
                keys={k:secrets.token_bytes(32) for k in KEYS}
                j=_journal(root,keys,True)
                _write(root,'credentials.vault',seal_credentials(json.dumps({k:v.hex() for k,v in keys.items()}).encode('ascii'),password))
                _check_tree(root)
                if j.verify()[0]!=0: raise RuntimeError('unexpected initial state')
                return dict(scope='synthetic-windows-evidence-lab',records=0,verified=True)
        with locked(root):
            _check_tree(root)
            keys=_keys(root,password)
            j=_journal(root,keys)
            if action=='append':
                event=Event('sample','contained','access_denied')
                now=int(time())
                c=ContextClaim('lab-operator',INSTANCE,secrets.token_hex(16),event,secrets.token_hex(16),now,now+30,'maintenance')
                tag=sign_context(c,keys['issuer'])
                verifier=ContextVerifier({'lab-operator':ContextIssuer(keys['issuer'],frozenset({'sample'}),frozenset({'maintenance'}))},
                          audience=INSTANCE,telemetry_keys=(keys['telemetry'],))
                if verifier.annotate(c.event_id,event,'review',c,tag).status!='annotated':
                    raise RuntimeError('synthetic claim rejected')
                j.record(c,tag,'review')
            n=j.verify()[0]
            if len(j.records())!=n: raise RuntimeError('evidence mismatch')
            _check_tree(root)
            return dict(scope='synthetic-windows-evidence-lab',records=n,verified=True)

def main(argv=None):
    p=argparse.ArgumentParser(description='Persistent synthetic Windows evidence lab (not a service)')
    p.add_argument('action',choices=('init','append','verify'))
    p.add_argument('state',type=Path)
    p.add_argument('--passphrase-stdin',action='store_true')
    args=p.parse_args(argv)
    try:
        _native()
        secret=_password(args.passphrase_stdin,args.action=='init')
        print(json.dumps(operation(args.state,secret,args.action),sort_keys=True),flush=True)
    except Exception:
        print('Windows evidence lab refused or uncertain; do not reinitialize',file=sys.stderr)
        return 2
    return 0

if __name__=='__main__':
    raise SystemExit(main())
