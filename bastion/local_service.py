"""Persistent local sample service; Linux/POSIX trusted owner, no public listener."""
import argparse
import getpass
import warnings
from contextlib import contextmanager
import json
import os
from pathlib import Path
import secrets
import signal
import stat
import sys
from threading import Thread
from time import time
from wsgiref.simple_server import make_server
from .audit import AuditError
from .checkpoint_store import CheckpointStore
from .context_journal import ContextJournal
from .context_review import ContextVerifier, ContextIssuer, ContextClaim, sign_context
from .containment import Scope
from .demo import INSTANCE, ASSET, STREAM, config, horizon, wait_for, request, LocalServer, Quiet
from .durable import DurableContainment
from .integrity import Checkpoint, seal
from .runtime import launch
from .snapshot_store import SnapshotStore
from .startup import load, MAX_CONFIG
from .credential_vault import seal_credentials, open_credentials, validate_password, MAX_ENVELOPE
from .local_admin import ADMIN_KEYS, ADMIN_FILES
from .external_checkpoint import EXTERNAL_KEY, external_path
from .local_supervisor_profile import SUPERVISOR_KEYS, sample_config, stores as supervisor_stores

KEY_NAMES=('config','snapshot','horizon','telemetry','journal','primary','witness','epoch0','epoch1','issuer')
FILES=('lock','config.json','horizon-anchor','history','containment','primary','witness','journal')


def _posix():
    if sys.platform!='linux':
        raise RuntimeError('persistent local sample currently requires Linux')


def _check(path,directory=False):
    s=path.lstat()
    if (not (stat.S_ISDIR(s.st_mode) if directory else stat.S_ISREG(s.st_mode))
            or s.st_uid!=os.getuid() or stat.S_IMODE(s.st_mode)&0o077
            or (not directory and s.st_nlink!=1)):
        raise ValueError('private owner-only state required')


def _write(path,data):
    with os.fdopen(os.open(path,os.O_WRONLY|os.O_CREAT|os.O_EXCL,0o600),'wb') as f:
        f.write(data)
        f.flush()
        os.fsync(f.fileno())


def _read(path,limit):
    _check(path)
    with path.open('rb') as f:
        data=f.read(limit+1)
    if len(data)>limit:
        raise ValueError('state file too large')
    return data


@contextmanager
def locked(root):
    _posix()
    import fcntl
    _check(root,True)
    _check(root/'lock')
    with (root/'lock').open('rb') as f:
        try:
            fcntl.flock(f,fcntl.LOCK_EX|fcntl.LOCK_NB)
        except BlockingIOError as exc:
            raise RuntimeError('state already in use') from exc
        yield


def _components(root,keys,initialize=False):
    a=CheckpointStore(root/'horizon-anchor',keys['horizon'],instance=INSTANCE,stream='horizon',initialize=initialize)
    store=SnapshotStore(root/'history',keys['snapshot'],instance=INSTANCE,
                        read_anchor=a.read,advance_anchor=a.advance,initialize=initialize)
    backend=DurableContainment(root/'containment',instance=INSTANCE,capacity=16,max_ttl=300,
                               protected_actors=('allowed',),initialize=initialize)
    p=CheckpointStore(root/'primary',keys['primary'],instance=INSTANCE,stream=STREAM,initialize=initialize)
    w=CheckpointStore(root/'witness',keys['witness'],instance=INSTANCE,stream=STREAM,initialize=initialize)
    journal=ContextJournal(root/'journal',keys['journal'],p,witness=w,
                           rotation_keys=(keys['epoch0'],keys['epoch1']),initialize=initialize)
    return store,backend,journal


def initialize(root,*,password=None,legacy=False,external_witness=None,supervised=False):
    _posix()
    if legacy:
        if password is not None: raise ValueError('ambiguous credential mode')
    else:
        validate_password(password)
    if supervised and legacy: raise ValueError('encrypted supervisor profile required')
    if external_witness is not None:
        if legacy: raise ValueError('encrypted external checkpoint required')
        external_path(root,external_witness,initialize=True)
    root.mkdir(mode=0o700,parents=False,exist_ok=False)
    _write(root/'lock',b'')
    with locked(root):
        keys={name:secrets.token_bytes(32) for name in KEY_NAMES+(() if legacy else ADMIN_KEYS)+((EXTERNAL_KEY,) if external_witness is not None else ())+ (SUPERVISOR_KEYS if supervised else ())}
        tokens={actor:secrets.token_hex(32) for actor in ('allowed','contained')}
        data=json.dumps(sample_config(supervised),separators=(',',':')).encode('ascii')
        cp=seal(data,keys['config'],instance=INSTANCE,purpose='config',generation=1)
        _write(root/'config.json',data)
        store,backend,journal=_components(root,keys,True)
        store.publish(horizon())
        if not legacy:
            from .local_admin import components
            components(root,keys,initialize=True,external_witness=external_witness)
        if supervised: supervisor_stores(root,keys,initialize=True)
        if backend.approve(Scope(ASSET,'contained'),300,approval_id='persistent-sample').status!='contained':
            raise RuntimeError('sample containment failed')
        # Write credentials last: a partially provisioned state is not admitted.
        plain=json.dumps(dict(keys={k:v.hex() for k,v in keys.items()},
               tokens=tokens,digest=cp.digest.hex(),tag=cp.tag.hex())).encode('ascii')
        name='credentials.json' if legacy else 'credentials.vault'
        _write(root/name,plain if legacy else seal_credentials(plain,password))
    return dict(initialized=True,scope='persistent-loopback-sample',credentials_file=str(root/name),
                credential_mode='legacy-plaintext' if legacy else 'encrypted',external_checkpoint=external_witness is not None,supervised=supervised)


def _hex(s):
    if type(s) is not str or len(s)!=64 or any(c not in '0123456789abcdef' for c in s):
        raise ValueError('invalid credential')
    return bytes.fromhex(s)


def existing(root,*,password=None,legacy=False,external_witness=None):
    for name in FILES:
        _check(root/name)
    if os.path.lexists(root/'credentials.pending'):
        raise ValueError('credential maintenance pending')
    name='credentials.json' if legacy else 'credentials.vault'
    other=root/('credentials.vault' if legacy else 'credentials.json')
    if os.path.lexists(other):
        raise ValueError('credential mode mismatch or ambiguous state')
    if legacy:
        if password is not None: raise ValueError('ambiguous credential mode')
        plain=_read(root/name,8192)
    else:
        plain=open_credentials(_read(root/name,MAX_ENVELOPE),password)
    return _validate_credentials(root,plain,external_witness=external_witness)


def _validate_credentials(root,plain,*,check_token_binding=True,external_witness=None):
    for name in FILES:
        _check(root/name)
    raw=json.loads(plain)
    if type(raw) is not dict or set(raw)!= {'keys','tokens','digest','tag'}:
        raise ValueError('invalid credential structure')
    if type(raw['keys']) is not dict or set(raw['keys']) not in (set(KEY_NAMES),set(KEY_NAMES+ADMIN_KEYS),set(KEY_NAMES+ADMIN_KEYS+(EXTERNAL_KEY,)),set(KEY_NAMES+ADMIN_KEYS+SUPERVISOR_KEYS),set(KEY_NAMES+ADMIN_KEYS+(EXTERNAL_KEY,)+SUPERVISOR_KEYS)):
        raise ValueError('invalid keys')
    keys={k:_hex(v) for k,v in raw['keys'].items()}
    if (EXTERNAL_KEY in keys)!=(external_witness is not None):
        raise ValueError('external checkpoint requirement mismatch')
    tokens=raw['tokens']
    if type(tokens) is not dict or set(tokens)!= {'allowed','contained'}:
        raise ValueError('invalid identities')
    if any(v is None for v in tokens.values()) and not all(k in keys for k in ADMIN_KEYS):
        raise ValueError('token lifecycle not provisioned')
    values=list(keys.values())+[_hex(v) for v in tokens.values() if v is not None]
    if len(set(values))!=len(values):
        raise ValueError('credential reuse')
    cp=Checkpoint(INSTANCE,'config',1,_hex(raw['digest']),_hex(raw['tag']))
    def read_config(limit):
        return _read(root/'config.json',limit-1)
    data=read_config(MAX_CONFIG+1)
    load(data,cp,keys['config'],instance=INSTANCE,generation=1)
    supervised=all(k in keys for k in SUPERVISOR_KEYS)
    if json.loads(data)!=sample_config(supervised):
        raise ValueError('unsupported local sample policy')
    store,backend,journal=_components(root,keys)
    if all(k in keys for k in ADMIN_KEYS):
        from .local_admin import components
        admin_journal,admin_checkpoint,_=components(root,keys,external_witness=external_witness)
        if check_token_binding:
            from .token_binding import verify_binding
            verify_binding(admin_journal,admin_checkpoint,keys,tokens)
    elif any(os.path.lexists(root/name) for name in ADMIN_FILES):
        raise ValueError('unexpected administration state')
    supervisor_stores(root,keys)
    return keys,tokens,cp,read_config,store,backend,journal


def verify_state(root,**credentials):
    with locked(root):
        _,_,_,_,store,backend,journal=existing(root,**credentials)
        restored=store.prepare(horizon(),allow_empty=False)
        cp=journal.verify()
        return dict(verified=True,records=len(journal.records()),checkpoint=cp[0],
                    restored=restored,scope='persistent-loopback-sample')


@contextmanager
def running(root,*,_health_key=None,active=False,**credentials):
    if type(active) is not bool or (active and (credentials.get('legacy',False) or _health_key is not None)):
        raise ValueError('active profile requires encrypted state and exclusive admission path')
    with locked(root):
        keys,tokens,cp,read_config,store,backend,journal=existing(root,**credentials)
        verifier=ContextVerifier({'local-operator':ContextIssuer(keys['issuer'],frozenset({ASSET}),frozenset({'maintenance'}))},
                                 audience=INSTANCE,telemetry_keys=(keys['telemetry'],))
        def app(env,begin):
            body=b'Bastion persistent local sample\n'
            begin('200 OK',[('Content-Type','text/plain'),('Content-Length',str(len(body))),('Cache-Control','no-store')])
            return [body]
        runtime=launch(app,read_config,cp,keys['config'],instance=INSTANCE,generation=1,
                       database=root/'containment',store=store,horizon=horizon(),telemetry_key=keys['telemetry'],
                       queue_capacity=128,backup_interval=1,context_verifier=verifier,context_journal=journal,
                       context_capacity=128,context_retention=120)
        health=None
        gate=monitor=None
        if _health_key is not None:
            from .runtime_health import runtime_health
            health=runtime_health(runtime,_health_key,instance=INSTANCE,
                    containment_ready=lambda: backend.check(Scope(ASSET,'allowed')).status=='clear' and backend.check(Scope(ASSET,'contained')).status in ('clear','contained'))
        def identity(env,begin):
            if health is not None and env.get('PATH_INFO')=='/healthz':
                return health(env,begin)
            env.pop('REMOTE_USER',None)
            supplied=env.get('HTTP_AUTHORIZATION','').encode('utf-8')
            for actor,token in tokens.items():
                if token is not None and secrets.compare_digest(supplied,('Bearer '+token).encode('ascii')):
                    env['REMOTE_USER']=actor
            return (gate if gate is not None else runtime.app)(env,begin)
        normal=False
        try:
            if active:
                from .active_gate import ActiveGate
                from .active_monitor import ActiveMonitor
                gate=ActiveGate(runtime)
                monitor=ActiveMonitor(gate,interval=0.25)
                monitor.start()
                wait_for(lambda:monitor.status=='healthy')
            else:
                wait_for(lambda:runtime.health().backup.status=='healthy')
            with make_server('127.0.0.1',0,identity,server_class=LocalServer,handler_class=Quiet) as server:
                yield server,runtime,journal,tokens,keys['issuer']
            normal=True
        finally:
            monitor_ok=True
            try:
                if monitor is not None:
                    monitor_ok=monitor.close(5) and monitor.status=='stopped' and gate.stopped_without_observed_fault()
            finally:
                workers_ok=runtime.close(5)
            if not workers_ok or not monitor_ok:
                raise RuntimeError('active admission or worker shutdown uncertain; no final publication')
            if normal:
                store.publish(runtime.horizon)


def exercise(root,**credentials):
    with running(root,**credentials) as (server,runtime,journal,tokens,issuer):
        thread=Thread(target=server.serve_forever,kwargs={'poll_interval':.02})
        thread.start()
        try:
            port=server.server_port
            decisions=dict(allowed=request(port,tokens['allowed']),contained=request(port,tokens['contained']),
                           unauthenticated=request(port))
            if decisions!=dict(allowed=200,contained=403,unauthenticated=403):
                raise RuntimeError('sample containment expired or unexpected HTTP decision')
            wait_for(lambda:runtime._queue.snapshot()['completed']>=1)
            matches=[x for x in runtime.context.references() if x[1].actor=='contained']
            if len(matches)!=1:
                raise RuntimeError('missing containment reference')
            ref,event,tier=matches[0]
            now=int(time())
            c=ContextClaim('local-operator',INSTANCE,ref,event,secrets.token_hex(16),now,now+30,'maintenance')
            if runtime.context.annotate(c,sign_context(c,issuer)).status!='annotated':
                raise RuntimeError('sample annotation failed')
            report=dict(http=decisions,records=len(journal.records()),restored=runtime.restored)
        finally:
            server.shutdown()
            thread.join(5)
            if thread.is_alive(): raise RuntimeError('listener did not stop')
    return dict(report,clean_shutdown=True)


def _password(from_stdin,confirm,prompt='Bastion passphrase: '):
    if from_stdin:
        raw=sys.stdin.buffer.readline(1026)
        if not raw.endswith(b'\n'):
            raise ValueError('bounded passphrase line required')
        password=raw[:-1]
    else:
        with warnings.catch_warnings():
            warnings.simplefilter('error',getpass.GetPassWarning)
            password=getpass.getpass(prompt).encode('utf-8')
            if confirm and getpass.getpass('Confirm passphrase: ').encode('utf-8')!=password:
                raise ValueError('passphrases differ')
    validate_password(password)
    return password


def main(argv=None):
    parser=argparse.ArgumentParser(description='Bastion persistent local sample (Linux; not production)')
    parser.add_argument('command',choices=('init','verify','exercise','serve','serve-active','migrate','rekey','contain','release','status','token-status','token-show','token-renew','token-revoke','supervise'))
    parser.add_argument('state',type=Path)
    parser.add_argument('--supervised',action='store_true',help='init only: provision signed supervisor profile')
    parser.add_argument('--external-witness',type=Path,help='required external checkpoint for externally provisioned state')
    parser.add_argument('--actor',choices=('allowed','contained'))
    parser.add_argument('--ttl',type=int)
    parser.add_argument('--revision',type=int)
    modes=parser.add_mutually_exclusive_group()
    modes.add_argument('--legacy-plaintext',action='store_true',help='explicit insecure V63 compatibility')
    modes.add_argument('--passphrase-stdin',action='store_true',help='read one bounded secret line from a trusted pipe')
    args=parser.parse_args(argv)
    root=args.state.absolute()
    try:
        if args.supervised and args.command!='init': raise ValueError('supervised is init-only')
        if args.command in ('token-status','token-show','token-renew','token-revoke'):
            if args.legacy_plaintext or args.actor is None or args.ttl is not None or args.revision is not None:
                raise ValueError('encrypted token operation requires explicit actor')
            if args.command=='token-show' and (not sys.stdout.isatty() or args.passphrase_stdin):
                raise ValueError('token display requires an interactive terminal')
            from .local_tokens import token_operation
            password=_password(args.passphrase_stdin,False)
            result=token_operation(root,password,args.command,args.actor,external_witness=args.external_witness)
            print(result if args.command=='token-show' else json.dumps(result,sort_keys=True),flush=True)
            return 0
        if args.command in ('contain','release','status'):
            if args.legacy_plaintext: raise ValueError('encrypted administration required')
            from .local_admin import administer
            password=_password(args.passphrase_stdin,False)
            result=administer(root,password,args.command,args.actor or 'contained',ttl=args.ttl,revision=args.revision,external_witness=args.external_witness)
            print(json.dumps(result,sort_keys=True),flush=True)
            return 0 if result['status'] in ('contained','revoked','clear') else 3
        if any(v is not None for v in (args.actor,args.ttl,args.revision)):
            raise ValueError('unexpected administration arguments')
        if args.command in ('migrate','rekey'):
            if args.legacy_plaintext:
                raise ValueError('maintenance requires encrypted target')
            from .vault_maintenance import migrate, rekey
            if args.command=='migrate':
                if args.external_witness is not None: raise ValueError('migration cannot provision external checkpoint')
                result=migrate(root,_password(args.passphrase_stdin,True,'New vault passphrase: '))
            else:
                old=_password(args.passphrase_stdin,False,'Current vault passphrase: ')
                new=_password(args.passphrase_stdin,True,'New vault passphrase: ')
                result=rekey(root,old,new,external_witness=args.external_witness)
            print(json.dumps(result,sort_keys=True),flush=True)
            return 0
        if args.command=='serve-active' and args.legacy_plaintext:
            raise ValueError('active profile requires encrypted state')
        password=None if args.legacy_plaintext else _password(args.passphrase_stdin,args.command=='init')
        credentials=dict(password=password,legacy=args.legacy_plaintext,external_witness=args.external_witness)
        if args.command=='init': result=initialize(root,supervised=args.supervised,**credentials)
        elif args.command=='supervise':
            if args.legacy_plaintext: raise ValueError('encrypted supervisor required')
            from .local_supervisor import supervise
            result=supervise(root,password,external_witness=args.external_witness)
            print(json.dumps(result,sort_keys=True),flush=True)
            return 0 if result['status']=='stopped' else 2
        elif args.command=='verify': result=verify_state(root,**credentials)
        elif args.command=='exercise': result=exercise(root,**credentials)
        else:
            # Do not inject KeyboardInterrupt into a request, SQLite transaction,
            # condition-variable operation or cleanup. The main-thread handler
            # only sets a flag; the current synchronous request finishes first.
            stopping=False
            def request_stop(signum, frame):
                nonlocal stopping
                stopping=True
            old=signal.signal(signal.SIGINT,request_stop)
            try:
                with running(root,active=args.command=='serve-active',**credentials) as (server,runtime,journal,_,__):
                    server.timeout=.1
                    print(json.dumps(dict(url='http://127.0.0.1:'+str(server.server_port)+'/',
                           restored=runtime.restored,records=len(journal.records()),
                           scope='persistent-loopback-sample',
                           **({'admission':'active'} if args.command=='serve-active' else {}))),flush=True)
                    while not stopping:
                        server.handle_request()
                result=dict(clean_shutdown=True)
            finally:
                signal.signal(signal.SIGINT,old)
        print(json.dumps(result,sort_keys=True),flush=True)
    except (OSError,ValueError,RuntimeError,EOFError,getpass.GetPassWarning) as exc:
        # Never dump credentials or arbitrary state contents into logs.
        print('Bastion local state refused: '+type(exc).__name__,file=sys.stderr)
        return 2
    return 0


if __name__=='__main__':
    raise SystemExit(main())
