"""Private local witnessed endpoint state; no implicit provisioning or repair.

A trusted parent, dedicated virtual service SID and cooperative single writer
are required. Local witnesses are not independent trust domains. A coordinated
rollback of all stores remains possible. No remote fallback or token mutation.
"""
from contextlib import contextmanager
from pathlib import Path
from .audit import Audit
from .checkpoint_store import CheckpointStore
from .endpoint_journal import EndpointJournal
from .windows_endpoint_profile import _require_service_identity
from . import windows_endpoint_keys as secrets

_STREAM='endpoint-v86'
_FILES={'lock','audit.db','primary.db','witness.db'}


def _roots(state,secret_root,*,new=False):
    state,secret_root=Path(state),Path(secret_root)
    for root in (state,secret_root):
        if not root.is_absolute():
            raise ValueError('absolute roots required')
        if new:
            if root.parent.resolve(strict=True)!=root.parent or root.exists() or root.is_symlink():
                raise ValueError('new unaliased roots required')
        elif root.resolve(strict=True)!=root or not root.is_dir():
            raise ValueError('existing unaliased roots required')
    if state==secret_root or state in secret_root.parents or secret_root in state.parents:
        raise ValueError('separate state and key roots required')
    return state,secret_root


def _check(state):
    from .windows_storage import check_root
    from .windows_evidence import _private
    check_root(state)
    if {p.name for p in state.iterdir()}!=_FILES:
        raise ValueError('unexpected or incomplete endpoint state')
    for name in sorted(_FILES):
        _private(state,state/name)
    if (state/'lock').stat().st_size!=1:
        raise ValueError('invalid endpoint lock')


def _journal(state,keys,asset,*,initialize=False):
    # All normal openings require existing database files and schema.
    primary=CheckpointStore(state/'primary.db',keys.primary,instance=asset,
                            stream=_STREAM,initialize=initialize)
    witness=CheckpointStore(state/'witness.db',keys.witness,instance=asset,
                            stream=_STREAM,initialize=initialize)
    audit=Audit(state/'audit.db',keys.audit,stream=_STREAM,
                existing_only=not initialize)
    return EndpointJournal.witnessed(audit,primary,witness,asset=asset)


def provision(state,secret_root,sid,name,asset):
    """Explicit first-time operation; partial failures require manual review."""
    from .windows_storage import create_root
    from .windows_evidence import _write,locked
    _require_service_identity(sid)
    state,secret_root=_roots(state,secret_root,new=True)
    secrets.provision(secret_root,sid,name,asset)
    keys=secrets.load(secret_root,sid,name,asset)
    create_root(state)
    _write(state,'lock',b'0')
    with locked(state):
        journal=_journal(state,keys,asset,initialize=True)
        _check(state)
        if journal.latest() is not None:
            raise RuntimeError('unexpected initial evidence')


@contextmanager
def open_state(state,secret_root,sid,name,asset):
    """Hold the exclusive cooperative writer lease across the service lifetime."""
    from .windows_evidence import locked
    _require_service_identity(sid)
    state,secret_root=_roots(state,secret_root)
    _check(state)
    with locked(state):
        _check(state)
        keys=secrets.load(secret_root,sid,name,asset)
        journal=_journal(state,keys,asset)
        yield journal,keys
        # Verify only on a normal exit. A fault is not a clean-stop checkpoint.
        _check(state)
        journal.latest()
        if secrets.load(secret_root,sid,name,asset)!=keys:
            raise RuntimeError('endpoint keys changed')
