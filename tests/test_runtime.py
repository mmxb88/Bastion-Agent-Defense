import json
import time
import unittest
from threading import Event as ThreadEvent, Thread
from wsgiref.simple_server import make_server
from bastion.audit import AuditError
from bastion.containment import Scope
from bastion.correlation import Event
from bastion.durable import DurableContainment
from bastion.integrity import seal
from bastion.runtime import launch
import test_snapshot_store as storage
import test_http_lab as http


class RuntimeTests(unittest.TestCase):
    setUp=storage.StoreTests.setUp
    open=storage.StoreTests.open
    new=storage.StoreTests.new
    event=storage.StoreTests.event
    publish=storage.StoreTests.publish
    request=http.HTTPTests.request

    def configure(self):
        self.db=self.root/'containment'
        self.backend=DurableContainment(self.db,instance='lab',capacity=8,max_ttl=30,initialize=True)
        self.data=json.dumps(dict(schema=1,asset='api',window=60,per_peer=64,global_limit=64,
                                  max_peers=8,capacity=8,max_ttl=30,protected_actors=[],protected_assets=[])).encode()
        self.key=b'c'*32
        self.cp=seal(self.data,self.key,instance='lab',purpose='config',generation=1)

    def app(self,env,begin):
        begin('200 OK',[('Content-Type','text/plain'),('Content-Length','2')])
        return [b'ok']

    def start(self,**kw):
        opts=dict(instance='lab',generation=1,database=self.db,store=self.store,horizon=self.new(),
                  telemetry_key=b't'*32,backup_interval=0.02,wall_clock=lambda:self.wall)
        opts.update(kw)
        r=launch(self.app,lambda limit:self.data[:limit],self.cp,self.key,**opts)
        self.addCleanup(r.close,2)
        return r

    def until(self,predicate):
        deadline=time.monotonic()+3
        while time.monotonic()<deadline:
            if predicate(): return
            time.sleep(0.005)
        self.fail('runtime condition timed out')

    def listen(self,r):
        self.tokens={'alice':'synthetic-alice','bob':'synthetic-bob'}
        def identity(env,begin):
            env.pop('REMOTE_USER',None)
            for actor,token in self.tokens.items():
                if env.get('HTTP_AUTHORIZATION')=='Bearer '+token:
                    env['REMOTE_USER']=actor
            return r.app(env,begin)
        server=make_server('127.0.0.1',0,identity,server_class=http.Server,handler_class=http.QuietHandler)
        self.port=server.server_port
        thread=Thread(target=server.serve_forever,kwargs={'poll_interval':0.01})
        thread.start()
        self.addCleanup(server.server_close)
        self.addCleanup(thread.join,2)
        self.addCleanup(server.shutdown)
        return server

    def test_real_http_lifecycle_and_restore(self):
        self.configure()
        # Force the first publication to have captured an empty horizon before
        # the HTTP denial. Its commit can succeed after the event was observed.
        entered,release=ThreadEvent(),ThreadEvent()
        advance=self.store._advance
        def delayed_first(old,new):
            if old[0]==0:
                entered.set()
                if not release.wait(10):
                    raise RuntimeError('fixture publication barrier timed out')
            return advance(old,new)
        self.store._advance=delayed_first
        r=self.start(allow_empty=True)
        self.addCleanup(release.set)
        self.assertTrue(entered.wait(5))
        server=self.listen(r)
        self.assertEqual(self.backend.approve(Scope('api','alice'),30,approval_id='test').status,'contained')
        self.assertEqual(self.request()[0],403)
        self.assertEqual(self.request('bob')[0],200)
        self.until(lambda:r._sink.snapshot()['observed']==1)
        self.assertEqual(r.health().backup.successes,0)
        self.assertEqual(len(r.horizon._events),1)
        release.set()
        # The first commit is deliberately empty. The second begins only
        # after that commit, and therefore includes the observed event.
        self.until(lambda:r.health().backup.successes>=2)
        server.shutdown()
        self.assertTrue(r.close(2))
        self.store=self.open()
        restored=self.start()
        self.assertEqual(restored.restored,1)
        self.assertEqual(restored.horizon._events[0][1],Event('api','alice','access_denied'))

    def test_no_implicit_bootstrap(self):
        self.configure()
        with self.assertRaises(AuditError): self.start()

    def test_invalid_config(self):
        self.configure()
        self.data+=b' '
        with self.assertRaises(ValueError): self.start(allow_empty=True)
        self.assertEqual(self.anchor.read()[0],0)

    def test_pending_snapshot_prevents_startup(self):
        self.configure()
        self.publish()
        self.store._advance=lambda old,new:False
        with self.assertRaises(AuditError): self.publish()
        self.store=self.open()
        with self.assertRaises(AuditError): self.start()

    def test_backup_failure_preserves_http(self):
        self.configure()
        self.store._advance=lambda old,new:False
        r=self.start(allow_empty=True)
        self.listen(r)
        self.until(lambda:r.health().backup.status=='degraded')
        self.assertEqual(self.backend.approve(Scope('api','alice'),30,approval_id='test').status,'contained')
        self.assertEqual(self.request()[0],403)
        self.assertEqual(self.request('bob')[0],200)

    def test_configuration_tamper_after_start(self):
        self.configure()
        r=self.start(allow_empty=True)
        self.listen(r)
        self.assertEqual(self.request('bob')[0],200)
        self.data+=b' '
        self.assertEqual(self.request('bob')[0],503)
        self.assertEqual(r.health().configuration,'configuration_changed')

    def test_existing_horizon_rejected(self):
        self.configure()
        self.event(0)
        with self.assertRaises(ValueError): self.start(allow_empty=True,horizon=self.h)

    def test_distinct_keys(self):
        self.configure()
        with self.assertRaises(ValueError): self.start(allow_empty=True,telemetry_key=self.key)
