"""Reference WSGI containment gate for authenticated routes only."""
from .containment import Scope, Result
from .denial_collector import DenialCollector
from .queued_denials import QueuedDenials


class ContainmentGate:
    def __init__(self, app, containment, *, asset, denial_collector=None):
        Scope(asset, 'validation')
        if denial_collector is not None and type(denial_collector) not in (DenialCollector, QueuedDenials):
            raise ValueError('invalid denial collector')
        self.denial_collector = denial_collector
        self.app = app
        self.containment = containment
        self.asset = asset

    @staticmethod
    def _reject(start_response, status):
        body = b'Request unavailable.\n'
        start_response(status, [('Content-Type', 'text/plain'),
                                ('Content-Length', str(len(body))),
                                ('Cache-Control', 'no-store')])
        return [body]

    def __call__(self, environ, start_response):
        # REMOTE_USER must be set by trusted upstream authentication, never
        # synthesized from client headers. Asset is fixed by server config.
        try:
            scope = Scope(self.asset, environ.get('REMOTE_USER'))
        except ValueError:
            return self._reject(start_response, '403 Forbidden')
        try:
            result = self.containment.check(scope)
        except Exception:
            return self._reject(start_response, '503 Service Unavailable')
        if type(result) is not Result:
            return self._reject(start_response, '503 Service Unavailable')
        if result.status == 'contained':
            if self.denial_collector is not None:
                self.denial_collector.record(scope)
            return self._reject(start_response, '403 Forbidden')
        if result.status != 'clear':
            return self._reject(start_response, '503 Service Unavailable')
        return self.app(environ, start_response)
