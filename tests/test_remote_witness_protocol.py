import unittest
from dataclasses import replace
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from bastion.remote_witness_protocol import (
    WitnessProtocolError, fresh_request, sign_request, verify_request,
    sign_response, verify_response,
)

ZERO = (0, bytes(32))
ONE = (1, b'a' * 32)
TWO = (2, b'b' * 32)


class ProtocolTests(unittest.TestCase):
    def setUp(self):
        self.client = Ed25519PrivateKey.generate()
        self.witness = Ed25519PrivateKey.generate()
        self.r = fresh_request('lab', 'admin')

    def test_read(self):
        sig = sign_request(self.r, self.client)
        verify_request(self.r, sig, self.client.public_key(), instance='lab', stream='admin')
        response, sig = sign_response(self.r, 'read', ONE, self.witness)
        self.assertEqual(verify_response(self.r, response, sig, self.witness.public_key()), ('read', ONE))

    def test_freshness_replay(self):
        response, sig = sign_response(self.r, 'read', ONE, self.witness)
        other = fresh_request('lab', 'admin')
        self.assertNotEqual(other.nonce, self.r.nonce)
        with self.assertRaises(WitnessProtocolError):
            verify_response(other, response, sig, self.witness.public_key())

    def test_wrong_keys(self):
        sig = sign_request(self.r, self.client)
        with self.assertRaises(InvalidSignature):
            verify_request(self.r, sig, self.witness.public_key(), instance='lab', stream='admin')
        response, sig = sign_response(self.r, 'read', ONE, self.witness)
        with self.assertRaises(InvalidSignature):
            verify_response(self.r, response, sig, self.client.public_key())

    def test_scope(self):
        sig = sign_request(self.r, self.client)
        with self.assertRaises(WitnessProtocolError):
            verify_request(self.r, sig, self.client.public_key(), instance='other', stream='admin')
        with self.assertRaises(InvalidSignature):
            verify_request(replace(self.r, stream='other'), sig, self.client.public_key(), instance='lab', stream='other')

    def test_altered_response(self):
        response, sig = sign_response(self.r, 'read', ONE, self.witness)
        with self.assertRaises(InvalidSignature):
            verify_response(self.r, replace(response, checkpoint=TWO), sig, self.witness.public_key())

    def test_advance_and_conflict(self):
        request = fresh_request('lab', 'admin', old=ZERO, new=ONE)
        for status, cp in [('advanced', ONE), ('conflict', TWO)]:
            response, sig = sign_response(request, status, cp, self.witness)
            self.assertEqual(verify_response(request, response, sig, self.witness.public_key()), (status, cp))
        for status, cp in [('advanced', TWO), ('conflict', ZERO), ('read', ONE)]:
            with self.assertRaises(WitnessProtocolError):
                sign_response(request, status, cp, self.witness)

    def test_bad_transition(self):
        for old, new in [(ZERO, TWO), (ONE, ZERO), (None, ONE), ((True, b'a'*32), TWO), ((0, b'a'*32), ONE)]:
            with self.assertRaises(WitnessProtocolError):
                fresh_request('lab', 'admin', old=old, new=new)

    def test_bad_challenge_and_identity(self):
        with self.assertRaises(WitnessProtocolError):
            replace(self.r, nonce=b'short').payload()
        with self.assertRaises(WitnessProtocolError):
            fresh_request('lab/other', 'admin')

    def test_request_binding(self):
        request = fresh_request('lab', 'admin', old=ZERO, new=ONE)
        response, sig = sign_response(request, 'advanced', ONE, self.witness)
        changed = replace(request, new=(1, b'c'*32))
        with self.assertRaises(WitnessProtocolError):
            verify_response(changed, response, sig, self.witness.public_key())
