"""Platform-neutral service lifecycle contract; not an SCM adapter."""
from threading import Lock


class ServiceLifecycle:
    """Single-use, fail-closed coordination; callbacks own actual resources.

    Admission must clean up its own partial failure. Shutdown must stop
    admission, drain workers and persist the final authenticated checkpoint.
    A fresh instance and full admission are required on restart.
    """

    def __init__(self, admit, shutdown):
        if not callable(admit) or not callable(shutdown):
            raise TypeError('callbacks required')
        self._admit, self._shutdown = admit, shutdown
        self._lock = Lock()
        self._state = 'new'

    @property
    def state(self):
        with self._lock:
            return self._state

    def start(self):
        with self._lock:
            if self._state != 'new':
                return False
            self._state = 'start_pending'
        try:
            if self._admit() is not True:
                raise RuntimeError('admission refused')
        except BaseException:
            with self._lock:
                self._state = 'failed'
            raise
        with self._lock:
            self._state = 'running'
        return True

    def stop(self):
        with self._lock:
            if self._state != 'running':
                return False
            self._state = 'stop_pending'
        try:
            if self._shutdown() is not True:
                raise RuntimeError('shutdown uncertain')
        except BaseException:
            with self._lock:
                self._state = 'failed'
            raise
        with self._lock:
            self._state = 'stopped'
        return True
