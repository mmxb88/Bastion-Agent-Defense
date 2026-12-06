"""Bounded real loopback workload; not a production load benchmark."""
from collections import Counter
from concurrent.futures import ThreadPoolExecutor
from time import perf_counter
import unittest
import test_http_lab as fixture


class AvailabilityTests(unittest.TestCase):
    per_peer = 64
    global_limit = 128
    setUp = fixture.HTTPTests.setUp
    request = fixture.HTTPTests.request
    command = fixture.HTTPTests.command

    def batch(self, actors):
        def one(actor):
            start = perf_counter()
            status, _ = self.request(actor)
            return status, (perf_counter() - start) * 1000
        with ThreadPoolExecutor(max_workers=4) as pool:
            results = list(pool.map(one, actors))
        return Counter(status for status, _ in results)

    def test_benign_within_budget(self):
        self.assertEqual(self.batch(['alice', 'bob', 'root'] * 16), {200: 48})
        self.assertEqual(self.calls, 48)

    def test_contained_identity_mixed_with_benign(self):
        self.assertEqual(self.command('alice').status, 'contained')
        self.assertEqual(self.batch(['alice', 'bob', 'root'] * 16), {403: 16, 200: 32})
        self.assertEqual(self.calls, 32)

    def test_shared_peer_budget_collateral(self):
        # All requests share the same loopback peer. Exhaustion by a contained
        # identity consumes the outer limiter's budget before containment.
        self.assertEqual(self.command('alice').status, 'contained')
        self.assertEqual(self.batch(['alice'] * 64), {403: 64})
        self.assertEqual(self.batch(['bob', 'root'] * 8), {429: 16})
        self.assertEqual(self.calls, 0)
