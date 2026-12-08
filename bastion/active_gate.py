"""Opt-in request-time health enforcement for the existing protected runtime.

Trusted application routes only; not a host firewall, endpoint sensor,
background monitor or automatic attack attribution. Already admitted work
is not cancelled. Caller owns listener shutdown and runtime worker drainage.
"""
from threading import Event, Lock
from .runtime import Runtime, RuntimeHealth
from .backup_worker import BackupHealth
from .visibility import Visibility


class ActiveGate:
    """Refuse new admission on uncertain integrity, visibility or persistence.

    Initial backup startup is temporarily unavailable, not a permanent fault.
    Once healthy, any nonhealthy sample latches until explicit fresh admission.
    The existing runtime still enforces authenticated actor and asset scope.
    """
    def __init__(self, runtime):
        if type(runtime) is not Runtime:
            raise ValueError('actual protected runtime required')
        self._runtime = runtime
        self._lock = Lock()
        self._ready = False
        self._fault = None
        self._stopped = Event()

    def _inspect(self):
        if self._stopped.is_set():
            return 'stopped'
        if self._fault is not None:
            return self._fault
        try:
            h = self._runtime.health()
            if (type(h) is not RuntimeHealth or type(h.visibility) is not Visibility
                    or type(h.backup) is not BackupHealth):
                raise ValueError('invalid runtime health')
            if h.configuration != 'healthy':
                self._fault = 'configuration_uncertain'
            elif h.visibility.status != 'healthy':
                self._fault = 'visibility_uncertain'
            elif h.context not in ('healthy', 'disabled'):
                self._fault = 'context_uncertain'
            elif (h.backup.status == 'starting' and not self._ready
                  and h.backup.worker_alive is True and h.backup.successes == 0):
                return 'starting'
            elif (h.backup.status != 'healthy' or h.backup.worker_alive is not True
                  or type(h.backup.successes) is not int or h.backup.successes < 1
                  or type(h.backup.generation) is not int or h.backup.generation < 1):
                self._fault = 'backup_uncertain'
            else:
                self._ready = True
        except Exception:
            self._fault = 'health_unavailable'
        return self._fault or 'healthy'

    def inspect(self):
        # A stuck or concurrent health sample must not queue new admissions.
        if self._stopped.is_set():
            return 'stopped'
        if not self._lock.acquire(blocking=False):
            return 'checking'
        try:
            result = self._inspect()
            return 'stopped' if self._stopped.is_set() else result
        finally:
            self._lock.release()

    def stop_admission(self):
        """Permanently refuse subsequent requests; not a worker-drain barrier."""
        self._stopped.set()

    def stopped_without_observed_fault(self):
        """Check the latched admission state after the caller drains the listener.

        Not a fresh probe or a guarantee that no unobserved fault occurred.
        A still-running probe makes the stop uncertain.
        """
        if not self._stopped.is_set() or not self._lock.acquire(blocking=False):
            return False
        try:
            return self._ready and self._fault is None
        finally:
            self._lock.release()

    def __call__(self, environ, start_response):
        # The health check is the admission linearization point. Work already
        # admitted may continue, even if a concurrent check later fails.
        if self.inspect() != 'healthy':
            body = b'Service unavailable.\n'
            start_response('503 Service Unavailable', [
                ('Content-Type', 'text/plain'), ('Content-Length', str(len(body))),
                ('Cache-Control', 'no-store')])
            return [body]
        return self._runtime.app(environ, start_response)
