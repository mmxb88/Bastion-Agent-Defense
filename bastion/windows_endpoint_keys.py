"""Explicit endpoint key provisioning and read-only loading, no fallback.

Protect four distinct 256-bit keys with user-scoped DPAPI. Bind the envelope
to the service SID, name, and asset. Provisioning is a separate operation
under the dedicated identity, never part of ordinary service startup.
Trusted private parent and cooperative single owner required.
"""
from dataclasses import dataclass,field
from pathlib import Path
from secrets import token_bytes
from .containment import _identifier
from .windows_service_secret import _crypt,_entropy,MAX_BLOB
from .windows_endpoint_profile import _require_service_identity

_MAGIC=b'BASTION-ENDPOINT-KEYS-v1\x00'
_FILE='endpoint.dpapi'


@dataclass(frozen=True)
class EndpointKeys:
    audit:bytes=field(repr=False)
    primary:bytes=field(repr=False)
    witness:bytes=field(repr=False)
    telemetry:bytes=field(repr=False)

    def __post_init__(self):
        values=(self.audit,self.primary,self.witness,self.telemetry)
        if (any(type(v) is not bytes or len(v)!=32 for v in values)
                or len(set(values))!=4):
            raise ValueError('four distinct 256-bit keys required')


def _binding(sid,name,asset):
    if not _identifier(asset):
        raise ValueError('invalid endpoint asset')
    return _entropy(sid,name)+b'\x00endpoint-keys-v1\x00'+asset.encode('utf-8')


def _protect(keys,sid,name,asset):
    if type(keys) is not EndpointKeys:
        raise ValueError('endpoint key bundle required')
    return _crypt(_MAGIC+keys.audit+keys.primary+keys.witness+keys.telemetry,
                  _binding(sid,name,asset),decrypt=False)


def _unprotect(raw,sid,name,asset):
    if type(raw) is not bytes or not 1<=len(raw)<=MAX_BLOB:
        raise ValueError('invalid endpoint protected blob')
    plain=_crypt(raw,_binding(sid,name,asset),decrypt=True)
    if len(plain)!=len(_MAGIC)+128 or not plain.startswith(_MAGIC):
        raise ValueError('invalid endpoint key envelope')
    payload=plain[len(_MAGIC):]
    return EndpointKeys(*(payload[i:i+32] for i in range(0,128,32)))


def provision(root,sid,name,asset):
    """Explicit one-time generation in a NEW private directory."""
    _binding(sid,name,asset)
    _require_service_identity(sid)
    from .windows_storage import create_root
    from .windows_evidence import _write
    root=Path(root)
    if (not root.is_absolute() or root.parent.resolve(strict=True)!=root.parent
            or root.exists() or root.is_symlink()):
        raise ValueError('new absolute private endpoint key root required')
    keys=EndpointKeys(*(token_bytes(32) for _ in range(4)))
    protected=_protect(keys,sid,name,asset)
    create_root(root)
    _write(root,_FILE,protected)


def load(root,sid,name,asset):
    """Read existing exact inventory under the intended service identity."""
    _binding(sid,name,asset)
    _require_service_identity(sid)
    from .windows_storage import check_root
    from .windows_evidence import _private
    root=Path(root)
    if not root.is_absolute() or root.resolve(strict=True)!=root:
        raise ValueError('absolute unaliased key root required')
    check_root(root)
    if {p.name for p in root.iterdir()}!={_FILE}:
        raise ValueError('unexpected endpoint key inventory')
    path=root/_FILE
    _private(root,path)
    with path.open('rb') as f:
        return _unprotect(f.read(MAX_BLOB+1),sid,name,asset)
