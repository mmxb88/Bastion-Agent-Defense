import unittest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from bastion.remote_witness_client import WitnessClient, WitnessUnavailable
from bastion.remote_witness_protocol import sign_response, verify_request, WitnessProtocolError

ZERO = (0, bytes(32))
ONE = (1, b'a' * 32)
OTHER = (1, b'b' * 32)


class ClientTests(unittest.TestCase):
    def setUp(self):
        self.signer = Ed25519PrivateKey.generate()
        self.client = Ed25519PrivateKey.generate()
        self.cp = ZERO
        self.calls = 0
        self.exchange = self.serve
        self.peer = WitnessClient(instance='lab', stream='admin', client_key=self.client,
                                  witness_key=self.signer.public_key(), exchange=lambda *a: self.exchange(*a))

    def serve(self, request, signature):
        self.calls += 1
        verify_request(request, signature, self.client.public_key(), instance='lab', stream='admin')
        if request.old is None:
            status = 'read'
        elif request.old == self.cp:
            self.cp, status = request.new, 'advanced'
        else:
            status = 'conflict'
        return sign_response(request, status, self.cp, self.signer)

    def test_read_advance_conflict(self):
        self.assertEqual(self.peer.read(), ZERO)
        self.assertTrue(self.peer.advance(ZERO, ONE))
        self.assertFalse(self.peer.advance(ZERO, OTHER))
        self.assertEqual(self.peer.read(), ONE)

    def test_old_generation_latches(self):
        self.peer.advance(ZERO, ONE)
        self.cp = ZERO
        with self.assertRaises(WitnessUnavailable): self.peer.read()
        self.cp = ONE
        before = self.calls
        with self.assertRaises(WitnessUnavailable): self.peer.read()
        self.assertEqual(self.calls, before)

    def test_same_generation_fork(self):
        self.peer.advance(ZERO, ONE)
        self.cp = OTHER
        with self.assertRaises(WitnessUnavailable): self.peer.read()

    def test_response_replay(self):
        def save(*a):
            self.saved = self.serve(*a)
            return self.saved
        self.exchange = save
        self.peer.read()
        self.exchange = lambda *a: self.saved
        with self.assertRaises(WitnessUnavailable): self.peer.read()

    def test_lost_ack_no_retry(self):
        def lost(*a):
            self.serve(*a)
            raise TimeoutError('simulated lost reply')
        self.exchange = lost
        with self.assertRaises(WitnessUnavailable): self.peer.advance(ZERO, ONE)
        self.assertEqual(self.cp, ONE)
        self.exchange = self.serve
        with self.assertRaises(WitnessUnavailable): self.peer.advance(ZERO, ONE)
        self.assertEqual(self.calls, 1)

    def test_bad_signature(self):
        self.exchange = lambda r, s: sign_response(r, 'read', ZERO, self.client)
        with self.assertRaises(WitnessUnavailable): self.peer.read()

    def test_bad_local_input_no_exchange(self):
        with self.assertRaises(WitnessProtocolError): self.peer.advance(ONE, ZERO)
        with self.assertRaises(WitnessProtocolError): self.peer.advance(None, None)
        self.assertEqual(self.calls, 0)
        self.assertEqual(self.peer.read(), ZERO)

    def test_distinct_keys(self):
        with self.assertRaises(WitnessProtocolError):
            WitnessClient(instance='lab', stream='admin', client_key=self.client,
                          witness_key=self.client.public_key(), exchange=self.serve)
