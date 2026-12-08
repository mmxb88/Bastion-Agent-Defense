"""Compare opt-in split budgets against the retained v0.17 HTTP baseline."""
import unittest
import sqlite3
from contextlib import closing
import test_availability as fixture


class SplitBudgetTests(unittest.TestCase):
    per_peer = 128
    global_limit = 128
    config_extra = dict(schema=2, per_actor=64, max_actors=8)
    setUp = fixture.AvailabilityTests.setUp
    request = fixture.AvailabilityTests.request
    command = fixture.AvailabilityTests.command
    batch = fixture.AvailabilityTests.batch

    def test_collateral_improved(self):
        self.assertEqual(self.command('alice').status, 'contained')
        self.assertEqual(self.batch(['alice'] * 64), {403: 64})
        self.assertEqual(self.batch(['bob', 'root'] * 8), {200: 16})
        self.assertEqual(self.calls, 16)

    def test_clear_actor_isolated(self):
        self.assertEqual(self.batch(['alice'] * 65), {200: 64, 429: 1})
        self.assertEqual(self.batch(['bob', 'root'] * 8), {200: 16})

    def test_global_ceiling_remains(self):
        self.assertEqual(self.command('alice').status, 'contained')
        self.assertEqual(self.batch(['alice'] * 128), {403: 128})
        self.assertEqual(self.request('bob')[0], 429)
        self.assertEqual(self.calls, 0)

    def test_benign(self):
        self.assertEqual(self.batch(['alice', 'bob', 'root'] * 16), {200: 48})

    def test_mixed(self):
        self.assertEqual(self.command('alice').status, 'contained')
        self.assertEqual(self.batch(['alice', 'bob', 'root'] * 16), {403: 16, 200: 32})

    def test_spoofed_identity(self):
        self.assertEqual(self.request(None, **{'Remote-User': 'root'})[0], 403)
        self.assertEqual(self.calls, 0)

    def test_locked_storage_refuses_without_allowing_application(self):
        # External write contention must not grant access or erase containment.
        self.assertEqual(self.command('alice').status,'contained')
        with closing(sqlite3.connect(self.path,timeout=2)) as db:
            db.execute('BEGIN IMMEDIATE')
            try:
                self.assertEqual(self.request('alice')[0],503)
                self.assertEqual(self.calls,0)
            finally:
                db.rollback()
        self.assertEqual(self.request('alice')[0],403)
        self.assertEqual(self.calls,0)
