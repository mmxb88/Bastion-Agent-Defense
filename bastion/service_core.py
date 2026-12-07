"""Candidate offline persistent-core lease for a dedicated SCM process.

No listener, service installer or token mutation.
The native admission path is not yet qualified for service identities.
"""
from contextlib import contextmanager
from pathlib import Path


class CoreLease:
    """Hold one admitted context until final verification and cleanup finish."""

    def __init__(self, opener):
        if not callable(opener):
            raise TypeError('opener required')
        self._opener = opener
        self._context = None
        self._finish = None
        self._used = False

    def admit(self):
        if self._used:
            raise RuntimeError('lease already used')
        self._used = True
        context = self._opener()
        finish = context.__enter__()
        if not callable(finish):
            context.__exit__(None, None, None)
            raise TypeError('final verification callback required')
        self._context, self._finish = context, finish
        return True

    def shutdown(self):
        if self._context is None:
            raise RuntimeError('no admitted lease')
        context, finish = self._context, self._finish
        self._context = self._finish = None
        try:
            if finish() is not True:
                raise RuntimeError('final verification uncertain')
        finally:
            context.__exit__(None, None, None)
        return True


@contextmanager
def open_windows_core(root, expected_sid, secret_provider, *, progress=lambda: None):
    """Existing synthetic V80 state only; never initialize or alter token owner."""
    import ctypes
    from ctypes import wintypes
    from .windows_acl import _native
    from .windows_storage import current_sid
    from .windows_owner import _apis, _ok, _info, _sid
    from .windows_admin import _admit, _keys
    from .windows_evidence import locked
    from .credential_vault import validate_password
    from .local_service import _components
    from .local_admin import components
    from .containment import Scope
    from .demo import ASSET, horizon

    _native()
    if not callable(secret_provider):
        raise TypeError('noninteractive secret provider required')
    sid = current_sid()
    if sid != expected_sid or sid in ('S-1-5-18', 'S-1-5-19', 'S-1-5-20'):
        raise ValueError('dedicated service identity required')
    a, k = _apis()
    token = wintypes.HANDLE()
    _ok(a.OpenProcessToken(k.GetCurrentProcess(), 0x0008, ctypes.byref(token)))
    try:
        user, owner = _info(a, token, 1), _info(a, token, 4)
        if not a.EqualSid(_sid(user), _sid(owner)):
            raise ValueError('default owner does not match service identity')
    finally:
        _ok(k.CloseHandle(token))

    progress()
    root = Path(root).absolute()
    with locked(root):
        _admit(root)
        progress()
        password = secret_provider()
        try:
            validate_password(password)
            keys = _keys(root, password)
        finally:
            del password
        progress()
        store, backend, evidence = _components(root, keys)
        progress()

        def verify():
            _admit(root)
            progress()
            restored = horizon()
            store.prepare(restored, allow_empty=False)
            evidence.verify()
            progress()
            # Constructing the administrative journal checks its exact anchor
            # and refuses unfinished intents; never recreate absent stores.
            components(root, keys, windows_lab=True)
            if backend.check(Scope(ASSET, 'allowed')).status != 'clear':
                raise RuntimeError('protected actor state uncertain')
            if backend.check(Scope(ASSET, 'contained')).status not in ('clear', 'contained'):
                raise RuntimeError('containment state uncertain')
            _admit(root)
            progress()
            return restored

        verify()

        def finish():
            restored = verify()
            store.publish(restored)
            progress()
            verify()
            return True

        yield finish


def run_core_scm(name, root, expected_sid, secret_provider):
    """SCM glue for offline lab only; explicit external credential provider."""
    from .windows_scm import run_scm
    notify = [lambda: None]
    def bind(callback):
        notify[0] = callback
    lease = CoreLease(lambda: open_windows_core(root, expected_sid, secret_provider,
                                               progress=lambda: notify[0]()))
    return run_scm(name, lease.admit, lease.shutdown, bind_progress=bind)
