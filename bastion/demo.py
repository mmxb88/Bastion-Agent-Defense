"""Ephemeral loopback demonstration; never a production listener."""
import argparse
from contextlib import contextmanager
import json
import secrets
import tempfile
from pathlib import Path
from threading import Thread
from time import monotonic, sleep, time
from http.client import HTTPConnection
from wsgiref.simple_server import make_server, WSGIRequestHandler, WSGIServer
from .checkpoint_store import CheckpointStore
from .context_journal import ContextJournal
from .context_review import ContextVerifier, ContextIssuer, ContextClaim, sign_context
from .containment import Scope
from .durable import DurableContainment
from .horizon import Horizon
from .integrity import seal
from .runtime import launch
from .snapshot_store import SnapshotStore

INSTANCE='demo'
ASSET='sample'
STREAM='context-journal-witnessed-rotating'


class Quiet(WSGIRequestHandler):
    def log_message(self,*args):
        pass


class LocalServer(WSGIServer):
    def get_request(self):
        sock,addr=super().get_request()
        sock.settimeout(2)
        return sock,addr


def config():
    return dict(schema=6,asset=ASSET,window=60,per_peer=128,global_limit=256,max_peers=16,
                capacity=16,max_ttl=300,protected_actors=['allowed'],protected_assets=[],
                per_actor=64,max_actors=16,max_inflight=4,reserved_inflight=0,reserve_actors=[],
                runtime=dict(window=3600,min_span=300,min_events=3,capacity=256,per_actor=128,
                             per_asset=256,distributed_actors=3,queue_capacity=128,
                             backup_interval=1,allow_empty=False),
                supervisor=dict(max_restarts=0,cooldown=0,probe_timeout_ms=500),
                context=dict(capacity=128,retention=120,verifier_capacity=256,verifier_window=60,
                             journal_capacity=1024,key_count=2,
                             issuers={'local-operator':dict(assets=[ASSET],roles=['maintenance'])}))


def horizon():
    return Horizon(capacity=256,per_actor=128,per_asset=256,distributed_actors=3)


def wait_for(predicate,timeout=5):
    end=monotonic()+timeout
    while monotonic()<end:
        if predicate(): return
        sleep(.01)
    raise RuntimeError('demo condition not reached')


@contextmanager
def session():
    """Only new temporary state and random credentials; never read user data."""
    with tempfile.TemporaryDirectory(prefix='bastion-demo-') as tmp:
        root=Path(tmp)
        keys={name:secrets.token_bytes(32) for name in
              ('config','snapshot','horizon','telemetry','journal','primary','witness','epoch0','epoch1','issuer')}
        tokens={actor:secrets.token_hex(32) for actor in ('allowed','contained')}
        cfg=config()
        data=json.dumps(cfg,separators=(',',':')).encode('ascii')
        (root/'config.json').write_bytes(data)
        cp=seal(data,keys['config'],instance=INSTANCE,purpose='config',generation=1)
        anchor=CheckpointStore(root/'horizon-anchor',keys['horizon'],instance=INSTANCE,stream='horizon',initialize=True)
        store=SnapshotStore(root/'history',keys['snapshot'],instance=INSTANCE,
                            read_anchor=anchor.read,advance_anchor=anchor.advance,initialize=True)
        store.publish(horizon())
        backend=DurableContainment(root/'containment',instance=INSTANCE,capacity=16,max_ttl=300,
                                   protected_actors=('allowed',),initialize=True)
        if backend.approve(Scope(ASSET,'contained'),300,approval_id='synthetic-demo').status!='contained':
            raise RuntimeError('demo containment provisioning failed')
        primary=CheckpointStore(root/'primary',keys['primary'],instance=INSTANCE,stream=STREAM,initialize=True)
        witness=CheckpointStore(root/'witness',keys['witness'],instance=INSTANCE,stream=STREAM,initialize=True)
        journal=ContextJournal(root/'journal',keys['journal'],primary,witness=witness,
                               rotation_keys=(keys['epoch0'],keys['epoch1']),initialize=True)
        verifier=ContextVerifier({'local-operator':ContextIssuer(keys['issuer'],frozenset({ASSET}),frozenset({'maintenance'}))},
                                 audience=INSTANCE,telemetry_keys=(keys['telemetry'],))
        def read_config(limit):
            with (root/'config.json').open('rb') as f:
                return f.read(limit)
        def app(env,begin):
            body=b'Bastion local demonstration\n'
            begin('200 OK',[('Content-Type','text/plain'),('Content-Length',str(len(body))),('Cache-Control','no-store')])
            return [body]
        runtime=launch(app,read_config,cp,keys['config'],instance=INSTANCE,generation=1,
                       database=root/'containment',store=store,horizon=horizon(),telemetry_key=keys['telemetry'],
                       queue_capacity=128,backup_interval=1,context_verifier=verifier,context_journal=journal,
                       context_capacity=128,context_retention=120)
        def identity(env,begin):
            env.pop('REMOTE_USER',None)
            supplied=env.get('HTTP_AUTHORIZATION','').encode('utf-8')
            for actor,token in tokens.items():
                if secrets.compare_digest(supplied,('Bearer '+token).encode('ascii')):
                    env['REMOTE_USER']=actor
            return runtime.app(env,begin)
        try:
            wait_for(lambda:runtime.health().backup.status=='healthy')
            with make_server('127.0.0.1',0,identity,server_class=LocalServer,handler_class=Quiet) as server:
                yield server,runtime,journal,primary,witness,tokens,keys['issuer']
        finally:
            if not runtime.close(5):
                raise RuntimeError('demo workers did not stop')


def request(port,token=None,headers=None):
    h=dict(headers or {})
    if token is not None: h['Authorization']='Bearer '+token
    conn=HTTPConnection('127.0.0.1',port,timeout=3)
    try:
        conn.request('GET','/',headers=h)
        with conn.getresponse() as response:
            response.read()
            return response.status
    finally:
        conn.close()


def self_test():
    with session() as (server,runtime,journal,primary,witness,tokens,issuer_key):
        thread=Thread(target=server.serve_forever,kwargs={'poll_interval':.02})
        thread.start()
        try:
            port=server.server_port
            decisions=dict(allowed=request(port,tokens['allowed']),
                           contained=request(port,tokens['contained']),
                           unauthenticated=request(port),
                           spoofed=request(port,headers={'Remote-User':'allowed','X-Forwarded-User':'allowed'}))
            if decisions!=dict(allowed=200,contained=403,unauthenticated=403,spoofed=403):
                raise RuntimeError('unexpected demo decision')
            wait_for(lambda:runtime._queue.snapshot()['completed']>=1)
            refs=runtime.context.references()
            matches=[x for x in refs if x[1].actor=='contained']
            if len(matches)!=1:
                raise RuntimeError('missing observed containment event')
            ref,event,tier=matches[0]
            now=int(time())
            claim=ContextClaim('local-operator',INSTANCE,ref,event,'demo-claim',now,now+30,'maintenance')
            result=runtime.context.annotate(claim,sign_context(claim,issuer_key))
            if result.status!='annotated' or result.tier!=tier or journal.verify()[0]!=1:
                raise RuntimeError('annotation retention failed')
            if primary.read()!=witness.read() or len(journal.records())!=1:
                raise RuntimeError('evidence mismatch')
            h=runtime.health()
            if (h.configuration,h.visibility.status,h.backup.status,h.context)!=('healthy','healthy','healthy','healthy'):
                raise RuntimeError('demo health degraded')
            report=dict(mode='self-test',scope='ephemeral-loopback',http=decisions,
                        encrypted_records=1,checkpoints_match=True,context_health=h.context)
        finally:
            server.shutdown()
            thread.join(5)
            if thread.is_alive():
                raise RuntimeError('demo listener did not stop')
    report['clean_shutdown']=True
    return report


def main(argv=None):
    parser=argparse.ArgumentParser(description='Bastion temporary loopback demonstration (not production)')
    parser.add_argument('--serve',action='store_true',help='serve temporarily on localhost; print session bearer tokens')
    args=parser.parse_args(argv)
    if not args.serve:
        print(json.dumps(self_test(),sort_keys=True),flush=True)
        return
    with session() as (server,_,__,___,____,tokens,_____):
        # Tokens are for the trusted local terminal only, not CI or public logs.
        print(json.dumps(dict(mode='serve',scope='ephemeral-loopback',
                   url='http://127.0.0.1:'+str(server.server_port)+'/',
                   tokens=tokens,containment_ttl_seconds=300,
                   notice='Local synthetic credentials; Ctrl-C to stop. Do not share tokens.')),flush=True)
        try:
            server.serve_forever(poll_interval=.1)
        except KeyboardInterrupt:
            pass
    print(json.dumps(dict(clean_shutdown=True)),flush=True)


if __name__=='__main__':
    main()
