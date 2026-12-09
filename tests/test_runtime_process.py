"""Owned child process tests; no external target."""
import http.client
import json
import os
import secrets
import sqlite3
import subprocess
import sys
import tempfile
import time
import unittest
from contextlib import closing
from pathlib import Path
from bastion.checkpoint_store import CheckpointStore
from bastion.containment import Scope
from bastion.durable import DurableContainment
from bastion.integrity import seal
from bastion.snapshot_store import SnapshotStore


class ProcessTests(unittest.TestCase):
    def setUp(self):
        tmp=tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root=Path(tmp.name)
        self.backend=DurableContainment(self.root/'containment',instance='lab',
                                        capacity=8,max_ttl=300,initialize=True)
        self.assertEqual(self.backend.approve(Scope('api','alice'),300,approval_id='lab').status,'contained')
        data=json.dumps(dict(schema=1,asset='api',window=60,per_peer=64,global_limit=64,
                             max_peers=8,capacity=8,max_ttl=300,protected_actors=[],protected_assets=[])).encode()
        (self.root/'config.json').write_bytes(data)
        self.keys={name:secrets.token_bytes(32) for name in ('config','anchor','snapshot','telemetry')}
        cp=seal(data,self.keys['config'],instance='lab',purpose='config',generation=1)
        self.tokens={name:secrets.token_hex(32) for name in ('alice','bob','observer')}
        (self.root/'credentials.json').write_text(json.dumps(dict(
            {name:key.hex() for name,key in self.keys.items()},
            digest=cp.digest.hex(),tag=cp.tag.hex(),tokens=self.tokens)),encoding='utf-8')
        self.anchor=CheckpointStore(self.root/'anchor',self.keys['anchor'],instance='lab',stream='horizon',initialize=True)
        SnapshotStore(self.root/'history',self.keys['snapshot'],instance='lab',
                      read_anchor=self.anchor.read,advance_anchor=self.anchor.advance,initialize=True)

    def spawn(self,bootstrap=False):
        out=tempfile.TemporaryFile()
        self.addCleanup(out.close)
        p=subprocess.Popen([sys.executable,'-W','error',str(Path(__file__).with_name('runtime_process_lab.py')),
                            str(self.root),'bootstrap' if bootstrap else 'restore'],
                           stdout=out,stderr=out,env=dict(os.environ,PYTHONPATH=str(Path(__file__).resolve().parents[1])))
        self.addCleanup(self.stop,p)
        return p,out

    @staticmethod
    def stop(p):
        if p.poll() is None:
            p.kill()
        p.wait(timeout=5)

    def ready(self,p,out):
        deadline=time.monotonic()+5
        while time.monotonic()<deadline:
            out.seek(0)
            line=out.readline()
            try:
                self.port=json.loads(line)['port']
                return
            except (ValueError,KeyError):
                if p.poll() is not None:
                    self.fail('child exited: '+out.read().decode(errors='replace')[-2000:])
            time.sleep(0.01)
        self.fail('child startup timeout')

    def request(self,actor,path='/'):
        conn=http.client.HTTPConnection('127.0.0.1',self.port,timeout=2)
        try:
            conn.request('GET',path,headers={'Authorization':'Bearer '+self.tokens[actor]})
            with conn.getresponse() as response:
                return response.status,response.read()
        finally:
            conn.close()

    def health(self):
        status,data=self.request('observer','/lab-health')
        self.assertEqual(status,200)
        return json.loads(data)

    def until(self,predicate):
        deadline=time.monotonic()+5
        while time.monotonic()<deadline:
            h=self.health()
            if predicate(h): return h
            time.sleep(0.01)
        self.fail('child health timeout')

    def committed_one(self):
        p,out=self.spawn(True)
        self.ready(p,out)
        self.assertEqual(self.request('alice')[0],403)
        self.assertEqual(self.request('bob')[0],200)
        h=self.until(lambda h:h['observed']==1)
        # The health response samples backup successes before sink observations.
        # One later success could still belong to a snapshot begun before the
        # denial. Require two completions after the observation watermark.
        self.until(lambda x:x['successes']>=h['successes']+2)
        self.stop(p)
        # Independently verify the committed bytes after the writer has exited.
        # Never assume a success counter alone proves the intended event exists.
        from bastion.horizon import Horizon
        recovered=Horizon()
        store=SnapshotStore(self.root/'history',self.keys['snapshot'],instance='lab',
                            read_anchor=self.anchor.read,advance_anchor=self.anchor.advance)
        self.assertEqual(store.recover(recovered),1,'committed denial absent before restart')
        return p

    def test_process_restart(self):
        p=self.committed_one()
        q,out=self.spawn()
        self.ready(q,out)
        self.assertNotEqual(p.pid,q.pid)
        self.assertEqual(self.health()['restored'],1)
        self.assertEqual(self.request('alice')[0],403)
        self.assertEqual(self.request('bob')[0],200)
        self.assertEqual(self.request('bob','/lab-health')[0],403)

    def test_missing_store_refuses_process_start(self):
        (self.root/'history').unlink()
        p,out=self.spawn()
        self.assertNotEqual(p.wait(timeout=5),0)
        self.assertFalse((self.root/'history').exists())
        out.seek(0)
        self.assertNotIn(b'"port":',out.read())

    def test_tampered_snapshot_refuses_process_start(self):
        self.committed_one()
        with closing(sqlite3.connect(self.root/'history')) as db,db:
            db.execute('UPDATE snapshots SET data=?',(b'bad',))
        p,out=self.spawn()
        self.assertNotEqual(p.wait(timeout=5),0)
        out.seek(0)
        self.assertNotIn(b'"port":',out.read())

    def test_config_mutation_live(self):
        p,out=self.spawn(True)
        self.ready(p,out)
        self.assertEqual(self.request('bob')[0],200)
        with (self.root/'config.json').open('ab') as f:f.write(b' ')
        self.assertEqual(self.request('bob')[0],503)
        self.assertEqual(self.health()['configuration'],'configuration_changed')
