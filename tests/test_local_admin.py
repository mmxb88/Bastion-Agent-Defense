import json
from pathlib import Path
import sqlite3
import subprocess
import sys
import tempfile
import unittest
from contextlib import closing
from unittest.mock import patch
from bastion.local_service import initialize, existing, verify_state, exercise, running
from bastion.local_admin import administer, components
from bastion.containment import Scope
from bastion.demo import ASSET, request
from bastion.admin_journal import AdminJournal

PASSWORD=b'synthetic-v66-strong-passphrase'

@unittest.skipUnless(sys.platform=='linux','Linux local administration')
class LocalAdminTests(unittest.TestCase):
    def setUp(self):
        tmp=tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root=Path(tmp.name)/'state'
        initialize(self.root,password=PASSWORD)

    def op(self,op,actor='contained',**kw):
        return administer(self.root,PASSWORD,op,actor,**kw)

    def test_release_and_contain_persist(self):
        status=self.op('status')
        self.assertEqual(status['status'],'contained')
        r=self.op('release',revision=status['revision'])
        self.assertEqual((r['status'],r['audit_records']),('revoked',2))
        with running(self.root,password=PASSWORD) as (server,_,__,tokens,___):
            from threading import Thread
            t=Thread(target=server.serve_forever,kwargs={'poll_interval':.02})
            t.start()
            try: self.assertEqual(request(server.server_port,tokens['contained']),200)
            finally:
                server.shutdown()
                t.join(5)
        r=self.op('contain',ttl=300)
        self.assertEqual((r['status'],r['audit_records']),('contained',4))
        self.assertEqual(exercise(self.root,password=PASSWORD)['http']['contained'],403)
        self.assertEqual(self.op('status')['revision'],r['revision'])

    def test_protected_actor(self):
        r=self.op('contain','allowed',ttl=30)
        self.assertEqual((r['status'],r['audit_records']),('protected',2))
        self.assertEqual(self.op('status','allowed')['status'],'clear')

    def test_stale_revision(self):
        old=self.op('status')['revision']
        self.op('release',revision=old)
        current=self.op('contain',ttl=300)['revision']
        self.assertNotEqual(old,current)
        self.assertEqual(self.op('release',revision=old)['status'],'not_current')
        self.assertEqual(self.op('status')['revision'],current)

    def test_wrong_passphrase_preserves_files(self):
        before={p.name:p.read_bytes() for p in self.root.iterdir()}
        with self.assertRaises(ValueError):
            administer(self.root,b'wrong-synthetic-password','contain','allowed',ttl=30)
        self.assertEqual({p.name:p.read_bytes() for p in self.root.iterdir()},before)

    def test_missing_admin_audit_refuses(self):
        (self.root/'admin-audit').unlink()
        with self.assertRaises(OSError): verify_state(self.root,password=PASSWORD)
        self.assertFalse((self.root/'admin-audit').exists())

    def test_tampered_admin_audit_refuses(self):
        self.op('contain','allowed',ttl=30)
        with closing(sqlite3.connect(self.root/'admin-audit')) as db,db:
            db.execute("UPDATE audit SET tag=? WHERE seq=1",(b'x'*32,))
        with self.assertRaises(ValueError): verify_state(self.root,password=PASSWORD)

    def test_incomplete_admin_intent_blocks_startup(self):
        keys,*_=existing(self.root,password=PASSWORD)
        journal,cp,_=components(self.root,keys)
        from bastion.admin import Command
        from time import time
        now=int(time())
        cmd=Command('local-admin','demo','test-intent','approve',Scope(ASSET,'contained'),now,now+30,30)
        journal._record(cmd,'intent:'+('a'*64))
        with self.assertRaises(ValueError):
            with running(self.root,password=PASSWORD): self.fail('unexpected listener')

    def test_exclusive_lock(self):
        with running(self.root,password=PASSWORD):
            with self.assertRaises(RuntimeError): self.op('status')

    def test_cli(self):
        p=subprocess.run([sys.executable,'-W','error','-m','bastion.local_service','status',str(self.root),'--passphrase-stdin'],
                         input=PASSWORD+b'\n',capture_output=True,timeout=30)
        self.assertEqual(p.returncode,0,p.stderr)
        self.assertEqual(json.loads(p.stdout)['status'],'contained')
        self.assertNotIn(PASSWORD,p.stdout+p.stderr)

    def test_legacy_not_provisioned(self):
        other=self.root.parent/'legacy'
        initialize(other,legacy=True)
        with self.assertRaises(ValueError):
            administer(other,PASSWORD,'status','contained')
        self.assertFalse((other/'admin-audit').exists())
