import json
import select
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from bastion.health import HealthEndpoint, authenticated_probe, _tag

KEY = b'k' * 32
CHILD = '''import sys, json
from pathlib import Path
from wsgiref.simple_server import make_server, WSGIRequestHandler
from bastion.health import HealthEndpoint
from bastion.health_guard import HealthAdmission
from bastion.integrity import seal
from bastion.durable import DurableContainment
from bastion.containment import Scope
from bastion.watchdog import monitored_start
root = Path(sys.argv[1]); mode = sys.argv[2]; key = bytes.fromhex(sys.stdin.readline().strip())
path = root / 'config.json'; db = root / 'state.db'
data = json.dumps(dict(schema=1,asset='api',window=30,per_peer=5,global_limit=10,max_peers=8,capacity=2,max_ttl=30,protected_actors=[],protected_assets=[])).encode()
path.write_bytes(data)
backend = DurableContainment(db,instance='lab',capacity=2,max_ttl=30,initialize=True)
cp = seal(data,b'c'*32,instance='lab',purpose='config',generation=1)
def read(limit):
    with path.open('rb') as f: return f.read(limit)
guard = monitored_start(lambda e,b: [],read,cp,b'c'*32,instance='lab',generation=1,database=db)
def ready(): return guard.inspect() == 'healthy' and backend.check(Scope('api','health-probe')).status in ('clear','contained')
endpoint = HealthEndpoint(ready,key,instance='lab')
def fake(env, begin):
    begin('204 No Content', []); return [b'']
class Quiet(WSGIRequestHandler):
    def log_message(self,*args): pass
if mode == 'fresh': endpoint = HealthAdmission(endpoint,key,instance='lab')
server = make_server('127.0.0.1',0,endpoint if mode in ('real','fresh') else fake,handler_class=Quiet)
print(server.server_port,flush=True)
server.serve_forever()
'''


class HealthTests(unittest.TestCase):
    def child(self, mode='real'):
        tmp = tempfile.TemporaryDirectory(); self.addCleanup(tmp.cleanup)
        root = Path(tmp.name)
        p = subprocess.Popen([sys.executable,'-c',CHILD,str(root),mode],stdin=subprocess.PIPE,stdout=subprocess.PIPE,stderr=subprocess.DEVNULL)
        def cleanup():
            if p.poll() is None: p.kill()
            p.wait(timeout=5); p.stdin.close(); p.stdout.close()
        self.addCleanup(cleanup)
        p.stdin.write(KEY.hex().encode()+b'\n'); p.stdin.flush()
        self.assertTrue(select.select([p.stdout],[],[],5)[0])
        return p,int(p.stdout.readline()),root

    def test_real_guard(self):
        p,port,_ = self.child()
        self.assertEqual(authenticated_probe(p,port,KEY,instance='lab').status,'healthy')
    def test_fresh_probe(self):
        p,port,_ = self.child('fresh')
        self.assertEqual(authenticated_probe(p,port,KEY,instance='lab',fresh=True).status,'healthy')
        self.assertEqual(authenticated_probe(p,port,KEY,instance='lab').status,'authentication_failed')
    def test_fake_endpoint(self):
        p,port,_ = self.child('fake')
        self.assertEqual(authenticated_probe(p,port,KEY,instance='lab').status,'authentication_failed')
    def test_wrong_key(self):
        p,port,_ = self.child()
        self.assertEqual(authenticated_probe(p,port,b'x'*32,instance='lab').status,'authentication_failed')
    def test_wrong_instance(self):
        p,port,_ = self.child()
        self.assertEqual(authenticated_probe(p,port,KEY,instance='other').status,'authentication_failed')
    def test_tamper_latched(self):
        p,port,root = self.child(); path=root/'config.json'; original=path.read_bytes()
        path.write_bytes(original+b' ')
        r=authenticated_probe(p,port,KEY,instance='lab'); self.assertEqual((r.status,r.http_status),('unexpected_status',503))
        path.write_bytes(original)
        self.assertEqual(authenticated_probe(p,port,KEY,instance='lab').http_status,503)
    def test_database_loss(self):
        p,port,root = self.child(); (root/'state.db').unlink()
        self.assertEqual(authenticated_probe(p,port,KEY,instance='lab').http_status,503)
    def test_exit(self):
        p,port,_ = self.child(); p.terminate(); p.wait(timeout=5)
        self.assertEqual(authenticated_probe(p,port,KEY,instance='lab').status,'process_exited')
    def test_domains_and_nonce_binding(self):
        n='a'*64; m='b'*64
        self.assertNotEqual(_tag(KEY,'lab',n,'request'),_tag(KEY,'lab',n,'response',204))
        self.assertNotEqual(_tag(KEY,'lab',n,'response',204),_tag(KEY,'lab',m,'response',204))
        self.assertNotEqual(_tag(KEY,'lab',n,'response',204),_tag(KEY,'lab',n,'response',503))
    def test_unauthorized_does_not_probe(self):
        def ready(): self.fail('unauthorized readiness invocation')
        endpoint=HealthEndpoint(ready,KEY,instance='lab'); statuses=[]
        endpoint({'REMOTE_ADDR':'127.0.0.1','PATH_INFO':'/healthz','REQUEST_METHOD':'GET'},lambda s,h:statuses.append(s))
        self.assertEqual(statuses,['403 Forbidden'])
    def test_ready_exception_signed(self):
        def ready(): raise RuntimeError('private')
        n='a'*64; endpoint=HealthEndpoint(ready,KEY,instance='lab'); result=[]
        body=endpoint({'REMOTE_ADDR':'127.0.0.1','PATH_INFO':'/healthz','REQUEST_METHOD':'GET','HTTP_X_BASTION_NONCE':n,'HTTP_X_BASTION_AUTH':_tag(KEY,'lab',n,'request')},lambda s,h:result.append((s,dict(h))))
        self.assertEqual(result[0][0],'503 Service Unavailable'); self.assertEqual(result[0][1]['X-Bastion-Proof'],_tag(KEY,'lab',n,'response',503)); self.assertEqual(body,[b''])
