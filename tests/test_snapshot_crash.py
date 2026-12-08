"""Deterministic forced child termination against temporary SQLite stores."""
import os
import sqlite3
import subprocess
import sys
import time
import unittest
from contextlib import closing
from pathlib import Path
from bastion.audit import AuditError
import test_snapshot_store as fixture


class CrashTests(unittest.TestCase):
    setUp=fixture.StoreTests.setUp
    open=fixture.StoreTests.open
    new=fixture.StoreTests.new
    event=fixture.StoreTests.event
    publish=fixture.StoreTests.publish
    recover=fixture.StoreTests.recover

    def kill_at(self,phase):
        with (self.root/'child.log').open('wb') as output:
            p=subprocess.Popen([sys.executable,'-W','error',str(Path(__file__).with_name('snapshot_crash_lab.py')),
                                str(self.root),phase],stdout=output,stderr=output,
                               env=dict(os.environ,PYTHONPATH=str(Path(__file__).resolve().parents[1])))
            try:
                deadline=time.monotonic()+5
                while time.monotonic()<deadline:
                    data=(self.root/'child.log').read_bytes()
                    if ('READY '+phase).encode() in data.splitlines():
                        self.assertIsNone(p.poll())
                        p.kill()
                        self.assertNotEqual(p.wait(timeout=5),0)
                        return
                    if p.poll() is not None:
                        self.fail('child exited before phase: '+data.decode(errors='replace')[-2000:])
                    time.sleep(0.01)
                self.fail('phase not reached: '+phase)
            finally:
                if p.poll() is None: p.kill()
                p.wait(timeout=5)

    def slots(self):
        with closing(sqlite3.connect(self.path)) as db:
            return [r[0] for r in db.execute('SELECT generation FROM snapshots ORDER BY generation')]

    def seed(self):
        self.event(0)
        self.assertEqual(self.publish()[0],1)

    def assert_pending(self):
        self.assertEqual(self.anchor.read()[0],1)
        self.assertEqual(self.slots(),[1,2])
        self.assertEqual(self.recover()[0],1)
        fresh=self.open()
        with self.assertRaises(AuditError): fresh.prepare(self.new(),wall_clock=lambda:self.wall)
        with self.assertRaises(AuditError): fresh.publish(self.new(),wall_clock=lambda:self.wall)
        self.assertEqual(self.slots(),[1,2])

    def test_kill_before_data_commit(self):
        self.seed()
        self.kill_at('data_precommit')
        self.assertEqual(self.anchor.read()[0],1)
        self.assertEqual(self.slots(),[1])
        fresh=self.open()
        h=self.new()
        self.assertEqual(fresh.prepare(h,wall_clock=lambda:self.wall),1)
        self.assertEqual(fresh.publish(h,wall_clock=lambda:self.wall)[0],2)

    def test_kill_after_data_commit(self):
        self.seed()
        self.kill_at('data_committed')
        self.assert_pending()

    def test_kill_before_anchor_commit(self):
        self.seed()
        self.kill_at('anchor_precommit')
        self.assert_pending()

    def test_kill_after_anchor_commit(self):
        self.seed()
        self.kill_at('anchor_committed')
        self.wall+=1
        self.assertEqual(self.anchor.read()[0],2)
        self.assertEqual(self.slots(),[1,2])
        self.assertEqual(self.open().prepare(self.new(),wall_clock=lambda:self.wall),2)

    def test_first_publication_interrupted(self):
        self.kill_at('data_committed')
        self.assertEqual(self.anchor.read()[0],0)
        self.assertEqual(self.slots(),[1])
        fresh=self.open()
        with self.assertRaises(AuditError):
            fresh.prepare(self.new(),allow_empty=True,wall_clock=lambda:self.wall)
        with self.assertRaises(AuditError): self.recover(fresh)
        self.assertEqual(self.slots(),[1])
