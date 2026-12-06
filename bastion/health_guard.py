"""Optional bounded freshness and concurrency guard for local readiness."""
import hmac
import json
import math
from threading import Lock, BoundedSemaphore
from time import time


def freshness_headers(key, instance, nonce, issued):
    payload = json.dumps(['bastion-health-fresh-v1', instance, nonce, issued], ensure_ascii=True, separators=(',', ':')).encode('ascii')
    return {'X-Bastion-Issued': str(issued), 'X-Bastion-Fresh': hmac.digest(key, payload, 'sha256').hex()}


class HealthAdmission:
    """One process/epoch; use a fresh independent key on restart."""
    def __init__(self, endpoint, key, *, instance, window=10, capacity=256, parallel=1, clock=time):
        if type(key) is not bytes or len(key) < 32 or type(instance) is not str or not 0 < len(instance) <= 128:
            raise ValueError('invalid credentials')
        if not all(type(v) is int and 1 <= v <= m for v, m in ((window, 60), (capacity, 4096), (parallel, 16))):
            raise ValueError('invalid limits')
        self.endpoint, self.key, self.instance = endpoint, key, instance
        self.window, self.capacity, self.clock = window, capacity, clock
        self.seen, self.high = {}, float('-inf')
        self.lock, self.slots = Lock(), BoundedSemaphore(parallel)

    @staticmethod
    def reject(begin, status):
        begin(status, [('Cache-Control', 'no-store'), ('Content-Length', '0')])
        return [b'']

    def __call__(self, env, begin):
        nonce, issued, proof = (env.get(k) for k in ('HTTP_X_BASTION_NONCE', 'HTTP_X_BASTION_ISSUED', 'HTTP_X_BASTION_FRESH'))
        if env.get('REMOTE_ADDR') != '127.0.0.1' or env.get('REQUEST_METHOD') != 'GET' or env.get('PATH_INFO') != '/healthz' or env.get('QUERY_STRING', ''):
            return self.reject(begin, '403 Forbidden')
        if not all(type(v) is str and len(v) == 64 and all(c in '0123456789abcdef' for c in v) for v in (nonce, proof)):
            return self.reject(begin, '403 Forbidden')
        if type(issued) is not str or not 1 <= len(issued) <= 12 or not issued.isascii() or not issued.isdecimal() or str(int(issued)) != issued:
            return self.reject(begin, '403 Forbidden')
        stamp = int(issued)
        expected = freshness_headers(self.key, self.instance, nonce, stamp)['X-Bastion-Fresh']
        if not hmac.compare_digest(proof, expected):
            return self.reject(begin, '403 Forbidden')
        with self.lock:
            now = self.clock()
            if type(now) not in (int, float) or not math.isfinite(now) or now < self.high:
                return self.reject(begin, '503 Service Unavailable')
            self.high = now
            if not stamp <= now < stamp + self.window:
                return self.reject(begin, '403 Forbidden')
            self.seen = {n: e for n, e in self.seen.items() if e > now}
            if nonce in self.seen:
                return self.reject(begin, '403 Forbidden')
            if len(self.seen) >= self.capacity or not self.slots.acquire(blocking=False):
                return self.reject(begin, '503 Service Unavailable')
            self.seen[nonce] = stamp + self.window
        try:
            # HealthEndpoint returns a materialized list; this wrapper is for it only.
            return self.endpoint(env, begin)
        finally:
            self.slots.release()
