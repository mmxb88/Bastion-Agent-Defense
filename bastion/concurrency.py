"""Bounded application concurrency with an explicit trusted reserve."""
from threading import Lock
from .containment import _identifier


class _Lease:
    def __init__(self, iterable, release):
        self.source, self.release = iterable, release
        self.closed = False
        try:
            self.iterator = iter(iterable)
        except BaseException:
            self.close()
            raise

    def __iter__(self):
        return self

    def __next__(self):
        if self.closed:
            raise StopIteration
        try:
            return next(self.iterator)
        except BaseException:
            self.close()
            raise

    def close(self):
        if not self.closed:
            self.closed = True
            try:
                close = getattr(self.source, 'close', None)
                if close is not None:
                    close()
            finally:
                self.release()


class ConcurrencyGate:
    """Place after trusted authentication and containment, before application."""
    def __init__(self, app, *, total, reserve, trusted=()):
        if type(total) is not int or type(reserve) is not int or not 1 <= total <= 1024 or not 0 <= reserve < total:
            raise ValueError('invalid capacity')
        if type(trusted) not in (tuple, list, frozenset) or len(trusted) > 128 or not all(_identifier(x) for x in trusted):
            raise ValueError('invalid trusted identities')
        self._app, self._total, self._reserve = app, total, reserve
        self._trusted = frozenset(trusted)
        self._active = self._ordinary = 0
        self._lock = Lock()

    def __call__(self, env, begin):
        actor = env.get('REMOTE_USER')
        if not _identifier(actor):
            return self._reject(begin, '403 Forbidden')
        ordinary = actor not in self._trusted
        with self._lock:
            admitted = self._active < self._total and (not ordinary or self._ordinary < self._total - self._reserve)
            if admitted:
                self._active += 1
                self._ordinary += int(ordinary)
        if not admitted:
            return self._reject(begin, '503 Service Unavailable')

        def release():
            with self._lock:
                self._active -= 1
                self._ordinary -= int(ordinary)

        try:
            response = self._app(env, begin)
        except BaseException:
            release()
            raise
        return _Lease(response, release)

    @staticmethod
    def _reject(begin, status):
        body = b'Service unavailable.\n'
        begin(status, [('Content-Type', 'text/plain'), ('Content-Length', str(len(body))), ('Cache-Control', 'no-store')])
        return [body]
