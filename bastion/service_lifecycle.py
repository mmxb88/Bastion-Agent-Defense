"""Platform-neutral service lifecycle contract; not an SCM adapter."""
from threading import Lock


class ServiceLifecycle:
    """Single-use, fail-closed coordination; callbacks own actual resources.

    Admission must clean up its own partial failure. Shutdown must stop
    admission, drain workers and persist the final authenticated checkpoint.
    A fresh instance and full admission are required on restart.
    A stop accepted during admission is deferred to the starting thread.
    True from stop means accepted, not necessarily completed; inspect state.
    """

    def __init__(self, admit, shutdown):
        if not callable(admit) or not callable(shutdown):
            raise TypeError('callbacks required')
        self._admit, self._shutdown = admit, shutdown
        self._lock = Lock()
        self._state = 'new'
        self._stop_requested = False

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
            if not self._stop_requested:
                self._state = 'running'
                return True
            self._state = 'stop_pending'
        self._finish_stop()
        return False

    def stop(self):
        with self._lock:
            if self._state == 'start_pending' and not self._stop_requested:
                self._stop_requested = True
                return True
            if self._state != 'running':
                return False
            self._state = 'stop_pending'
        return self._finish_stop()

    def _finish_stop(self):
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
