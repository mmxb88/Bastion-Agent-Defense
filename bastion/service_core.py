"""Candidate offline persistent-core lease for a dedicated SCM process.

No listener, service installer or token mutation.
V81 offline path qualified in native SCM lab; V82 remote path is a candidate.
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


    def abort(self):
        """Release the lease without publishing a clean-stop checkpoint."""
        if self._context is None:
            raise RuntimeError('no admitted lease')
        context = self._context
        self._context = self._finish = None
        context.__exit__(None, None, None)


def open_windows_core(root, expected_sid, secret_provider, *, progress=lambda: None):
    """V81 offline path; never initialize or alter token owner."""
    return _open_windows_core(root, expected_sid, secret_provider, progress=progress,
                              remote=None)


def open_windows_core_remote(root, expected_sid, secret_provider, remote, *,
                             progress=lambda: None, _bind_idle=None):
    """V82 explicit remote-required path; never fall back to the offline profile."""
    from .remote_witness_client import WitnessClient
    from .local_admin import STREAM
    from .demo import INSTANCE
    if (type(remote) is not WitnessClient or remote._instance != INSTANCE
            or remote._stream != STREAM):
        raise ValueError('required remote witness configuration missing or invalid')
    return _open_windows_core(root, expected_sid, secret_provider, progress=progress,
                              remote=remote, bind_idle=_bind_idle)


@contextmanager
def _open_windows_core(root, expected_sid, secret_provider, *, progress, remote, bind_idle=None):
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
    from .local_admin import components, remote_components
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
        # Refuse stale administrative state before constructing the other
        # persistent components; the remote profile has no offline fallback.
        if remote is not None:
            remote_components(root, keys, remote, windows_lab=True)
            progress()
        store, backend, evidence = _components(root, keys)
        progress()

        observation_clock = 0

        def verify():
            nonlocal observation_clock
            _admit(root)
            progress()
            if remote is not None:
                remote_components(root, keys, remote, windows_lab=True)
                progress()
            restored = horizon()
            store.prepare(restored, allow_empty=False)
            evidence.verify()
            progress()
            # Constructing the administrative journal checks its exact anchor
            # and refuses unfinished intents; never recreate absent stores.
            if remote is None:
                components(root, keys, windows_lab=True)
            scopes = (Scope(ASSET, 'allowed'), Scope(ASSET, 'contained'))
            if bind_idle is not None:
                # A health probe must not update durable clock/expiry state.
                observation_clock, (allowed, contained) = backend.observe(
                    scopes, previous=observation_clock)
            else:
                allowed, contained = (backend.check(s) for s in scopes)
            if allowed.status != 'clear':
                raise RuntimeError('protected actor state uncertain')
            if contained.status not in ('clear', 'contained'):
                raise RuntimeError('containment state uncertain')
            _admit(root)
            progress()
            return restored

        verify()
        if bind_idle is not None:
            def idle():
                verify()
                return True
            bind_idle(idle)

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

def run_core_scm_remote(name, root, expected_sid, secret_provider, remote):
    """Explicit V82 remote-required SCM profile, no legacy fallback."""
    from .windows_scm import run_scm
    notify = [lambda: None]
    def bind(callback):
        notify[0] = callback
    lease = CoreLease(lambda: open_windows_core_remote(
        root, expected_sid, secret_provider, remote, progress=lambda: notify[0]()))
    return run_scm(name, lease.admit, lease.shutdown, bind_progress=bind)


class MonitoredCore:
    """Single-thread coordinator; no clean publication after observed fault."""
    def __init__(self, opener):
        self._idle = None
        self._fault = False
        self._lease = CoreLease(lambda: opener(self._bind))

    def _bind(self, callback):
        if self._idle is not None or not callable(callback):
            raise ValueError('one idle verification callback required')
        self._idle = callback

    def admit(self):
        self._lease.admit()
        if self._idle is None:
            self._lease.abort()
            raise RuntimeError('idle verification unavailable')
        return True

    def inspect(self):
        if self._lease._context is None:
            raise RuntimeError('no admitted monitored lease')
        if self._fault:
            raise RuntimeError('idle verification fault latched')
        try:
            if self._idle is None or self._idle() is not True:
                raise RuntimeError('idle verification refused')
            return True
        except BaseException:
            self._fault = True
            raise

    def shutdown(self):
        if self._fault:
            self._lease.abort()
            raise RuntimeError('idle verification failed; no clean checkpoint')
        return self._lease.shutdown()


def run_core_scm_monitored_remote(name, root, expected_sid, secret_provider, remote):
    """V83 explicit remote-required periodic verification; no fallback."""
    from .windows_scm import run_scm
    notify = [lambda: None]
    def bind(callback):
        notify[0] = callback
    core = MonitoredCore(lambda bind_idle: open_windows_core_remote(
        root, expected_sid, secret_provider, remote, progress=lambda: notify[0](),
        _bind_idle=bind_idle))
    return run_scm(name, core.admit, core.shutdown, bind_progress=bind,
                   idle=core.inspect, interval=30)
