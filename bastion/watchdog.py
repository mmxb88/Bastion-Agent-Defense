"""Request-time configuration integrity guard; no background thread."""
import hashlib
import hmac
from threading import Lock
from .startup import MAX_CONFIG, start


class Watchdog:
    def __init__(self, app, read_config, *, authenticated_data):
        if not callable(read_config) or type(authenticated_data) is not bytes or len(authenticated_data) > MAX_CONFIG:
            raise ValueError('invalid watchdog input')
        self._app = app
        self._read = read_config
        self._digest = hashlib.sha256(authenticated_data).digest()
        self._fault = None
        self._lock = Lock()

    def inspect(self):
        """Latch the first fault; no in-place reset or automatic recovery."""
        with self._lock:
            if self._fault is not None:
                return self._fault
            try:
                data = self._read(MAX_CONFIG + 1)
                if type(data) is not bytes or len(data) > MAX_CONFIG:
                    self._fault = 'configuration_invalid'
                elif not hmac.compare_digest(hashlib.sha256(data).digest(), self._digest):
                    self._fault = 'configuration_changed'
            except Exception:
                self._fault = 'configuration_unavailable'
            return self._fault or 'healthy'

    def __call__(self, environ, start_response):
        if self.inspect() != 'healthy':
            body = b'Service unavailable.\n'
            start_response('503 Service Unavailable', [('Content-Type', 'text/plain'),
                           ('Content-Length', str(len(body))), ('Cache-Control', 'no-store')])
            return [body]
        return self._app(environ, start_response)


def monitored_start(app, read_config, checkpoint, key, *, instance, generation, database, denial_collector=None):
    """Pin the exact authenticated startup bytes, not an unverified reread."""
    data = read_config(MAX_CONFIG + 1)
    protected = start(app, data, checkpoint, key, instance=instance,
                      generation=generation, database=database, denial_collector=denial_collector)
    guard = Watchdog(protected, read_config, authenticated_data=data)
    if guard.inspect() != 'healthy':
        raise ValueError('configuration changed during startup')
    return guard
