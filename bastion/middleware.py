"""WSGI reference adapter; run behind a correctly configured trusted boundary."""
from .engine import Engine

class BastionMiddleware:
    def __init__(self, app, engine=None, *, identity=False):
        if type(identity) is not bool:
            raise ValueError('invalid identity mode')
        self.identity = identity
        self.app = app
        self.engine = engine if engine is not None else Engine()

    def __call__(self, environ, start_response):
        # Intentionally ignores X-Forwarded-For and all other client headers.
        # Identity mode requires a trusted authentication layer and containment gate.
        field = 'REMOTE_USER' if self.identity else 'REMOTE_ADDR'
        result = self.engine.decide(environ.get(field), environ.get('REQUEST_METHOD'))
        if result.allow:
            return self.app(environ, start_response)
        labels = {400: 'Bad Request', 405: 'Method Not Allowed', 429: 'Too Many Requests', 503: 'Service Unavailable'}
        body = b'Request rejected by local policy.\n'
        start_response(f'{result.status} {labels[result.status]}', [('Content-Type', 'text/plain'), ('Content-Length', str(len(body))), ('Cache-Control', 'no-store')])
        return [body]
