"""Test-only loopback service; never use this synthetic authentication in production."""
import json
import secrets
import sys
from pathlib import Path
from wsgiref.simple_server import make_server, WSGIRequestHandler
from bastion.checkpoint_store import CheckpointStore
from bastion.horizon import Horizon
from bastion.integrity import Checkpoint
from bastion.runtime import launch
from bastion.runtime_health import runtime_health
from bastion.startup import load
from bastion.durable import DurableContainment
from bastion.containment import Scope
from bastion.snapshot_store import SnapshotStore


class Quiet(WSGIRequestHandler):
    def log_message(self,*args):
        pass


def main():
    root=Path(sys.argv[1])
    bootstrap=sys.argv[2]=='bootstrap'
    credentials=json.loads((root/'credentials.json').read_bytes())
    key=lambda name:bytes.fromhex(credentials[name])
    cp=Checkpoint('lab','config',1,key('digest'),key('tag'))
    anchor=CheckpointStore(root/'anchor',key('anchor'),instance='lab',stream='horizon')
    store=SnapshotStore(root/'history',key('snapshot'),instance='lab',
                        read_anchor=anchor.read,advance_anchor=anchor.advance)
    def read_config(limit):
        with (root/'config.json').open('rb') as f:
            return f.read(limit)
    def app(env,begin):
        begin('200 OK',[('Content-Type','text/plain'),('Content-Length','2')])
        return [b'ok']
    cfg=load(read_config(16385),cp,key('config'),instance='lab',generation=1)
    if cfg.supervisor is None or bootstrap:
        raise ValueError('strict restore-only laboratory')
    names=('window','min_span','min_events','capacity','per_actor','per_asset','distributed_actors')
    runtime=launch(app,read_config,cp,key('config'),instance='lab',generation=1,
                   database=root/'containment',store=store,horizon=Horizon(**dict(zip(names,cfg.runtime[:7]))),
                   telemetry_key=key('telemetry'),queue_capacity=cfg.runtime[7],
                   backup_interval=cfg.runtime[8],allow_empty=cfg.runtime[9])
    backend=DurableContainment(root/'containment',instance='lab',capacity=cfg.capacity,max_ttl=cfg.max_ttl,
                               protected_actors=cfg.protected_actors,protected_assets=cfg.protected_assets)
    endpoint=runtime_health(runtime,key('health'),instance='lab',
                            containment_ready=lambda:backend.check(Scope('api','health-probe')).status in ('clear','contained'))
    def identity(env,begin):
        if env.get('PATH_INFO')=='/healthz':
            return endpoint(env,begin)
        env.pop('REMOTE_USER',None)
        supplied=env.get('HTTP_AUTHORIZATION','').encode('utf-8')
        for actor,token in credentials['tokens'].items():
            if secrets.compare_digest(supplied,('Bearer '+token).encode('ascii')):
                env['REMOTE_USER']=actor
        if env.get('PATH_INFO')=='/lab-health':
            if env.get('REMOTE_USER')!='observer':
                begin('403 Forbidden',[('Content-Length','0')])
                return [b'']
            h=runtime.health()
            data=json.dumps(dict(restored=runtime.restored, generation=h.backup.generation,
                                 successes=h.backup.successes, backup=h.backup.status,
                                 configuration=h.configuration,visibility=h.visibility.status,
                                 observed=runtime._sink.snapshot()['observed'])).encode()
            begin('200 OK',[('Content-Type','application/json'),('Content-Length',str(len(data)))])
            return [data]
        return runtime.app(env,begin)
    try:
        with make_server('127.0.0.1',0,identity,handler_class=Quiet) as server:
            print(json.dumps(dict(port=server.server_port)),flush=True)
            server.serve_forever()
    finally:
        runtime.close(2)


if __name__=='__main__':
    main()
