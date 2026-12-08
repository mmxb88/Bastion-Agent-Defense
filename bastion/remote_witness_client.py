"""Signed witness client; transport is explicitly supplied by the caller.

One cooperative coordinator. Any uncertain exchange latches the client;
no automatic retries or reset. Reopening requires independent reconciliation.
"""
from threading import Lock
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey, Ed25519PublicKey,
)
from .remote_witness_protocol import (
    _name, fresh_request, sign_request, verify_response, WitnessProtocolError,
)


class WitnessUnavailable(RuntimeError):
    pass


class WitnessClient:
    def __init__(self, *, instance, stream, client_key, witness_key, exchange):
        self._instance, self._stream = _name(instance), _name(stream)
        if (not isinstance(client_key, Ed25519PrivateKey)
                or not isinstance(witness_key, Ed25519PublicKey)
                or client_key.public_key().public_bytes_raw() == witness_key.public_bytes_raw()
                or not callable(exchange)):
            raise WitnessProtocolError('invalid witness client configuration')
        self._signer, self._witness, self._exchange = client_key, witness_key, exchange
        self._lock, self._high, self._fault = Lock(), None, False

    def _call(self, request):
        with self._lock:
            if self._fault:
                raise WitnessUnavailable('witness reconciliation required')
            try:
                reply, signature = self._exchange(request, sign_request(request, self._signer))
                status, cp = verify_response(request, reply, signature, self._witness)
                if self._high is not None and (cp[0] < self._high[0] or
                        (cp[0] == self._high[0] and cp != self._high)):
                    raise WitnessProtocolError('witness regression')
                self._high = cp
                return status, cp
            except Exception as exc:
                self._fault = True
                raise WitnessUnavailable('witness exchange uncertain') from exc

    def read(self):
        return self._call(fresh_request(self._instance, self._stream))[1]

    def advance(self, old, new):
        request = fresh_request(self._instance, self._stream, old=old, new=new)
        if request.old is None:
            raise WitnessProtocolError('advance requires checkpoints')
        return self._call(request)[0] == 'advanced'
