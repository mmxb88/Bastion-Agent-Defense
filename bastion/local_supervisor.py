"""Foreground Linux owner of a single child, with durable restart limit and fault latch."""
import json
import os
import secrets
import select
import signal
import subprocess
import sys
from pathlib import Path
from threading import Thread
from time import monotonic,sleep
from .health import authenticated_probe
from .demo import INSTANCE,horizon
from .local_supervisor_profile import SUPERVISOR_KEYS, LIMIT, COOLDOWN, TIMEOUT_MS, stores


def _emit(data):
    print(json.dumps(data,sort_keys=True),flush=True)


def _stop(child):
    if child is None: return
    if child.stdin is not None:
        try: child.stdin.close()
        except OSError: pass
    if child.poll() is None:
        try: child.wait(timeout=8)
        except subprocess.TimeoutExpired:
            child.terminate()
            try: child.wait(timeout=2)
            except subprocess.TimeoutExpired:
                child.kill()
                child.wait(timeout=2)
    if child.stdout is not None: child.stdout.close()


def _spawn(root,password,external):
    key=secrets.token_bytes(32)
    args=[sys.executable,'-m','bastion.local_supervisor','child',str(root)]
    if external is not None: args.append(str(external))
    child=subprocess.Popen(args,stdin=subprocess.PIPE,stdout=subprocess.PIPE,
                           stderr=subprocess.DEVNULL,start_new_session=True)
    try:
        child.stdin.write(password+b'\n'+key.hex().encode('ascii')+b'\n')
        child.stdin.flush()
        deadline=monotonic()+10
        data=b''
        while b'\n' not in data:
            remain=deadline-monotonic()
            if remain<=0 or not select.select([child.stdout],[],[],remain)[0]:
                raise RuntimeError('child readiness timeout')
            part=os.read(child.stdout.fileno(),1024)
            if not part: raise RuntimeError('child exited before readiness')
            data+=part
            if len(data)>2048: raise RuntimeError('invalid readiness')
        info=json.loads(data)
        port=info['port']
        if type(port) is not int or not 1<=port<=65535 or child.poll() is not None:
            raise RuntimeError('invalid child readiness')
        if authenticated_probe(child,port,key,instance=INSTANCE,timeout=TIMEOUT_MS/1000,fresh=True).status!='healthy':
            raise RuntimeError('child readiness authentication failed')
        return child,port,key
    except BaseException:
        _stop(child)
        raise


def supervise(root,password,*,external_witness=None):
    from .local_service import _check,locked,existing,verify_state
    import fcntl
    _check(root,True)
    _check(root/'supervisor-lock')
    child=None
    with (root/'supervisor-lock').open('rb') as lock:
        fcntl.flock(lock,fcntl.LOCK_EX|fcntl.LOCK_NB)
        with locked(root):
            keys,_,_,_,_,_,_=existing(root,password=password,external_witness=external_witness)
            if not all(k in keys for k in SUPERVISOR_KEYS): raise ValueError('supervisor not provisioned')
            budget,latch=stores(root,keys)
        def block(reason):
            return dict(status='blocked',reason=latch.trip(reason),attempts=budget.read())
        fault=latch.read()
        if fault is not None: return dict(status='blocked',reason=fault,attempts=budget.read())
        attempts=budget.read()
        def preflight():
            try:
                return verify_state(root,password=password,external_witness=external_witness)['verified'] is True
            except Exception:
                return False
        previous=signal.signal(signal.SIGTERM,lambda *_: (_ for _ in ()).throw(KeyboardInterrupt()))
        try:
            if not preflight(): return block('preflight_rejected')
            try: child,port,key=_spawn(root,password,external_witness)
            except Exception: return block('replacement_unhealthy')
            _emit(dict(status='started',pid=child.pid,port=port,attempts=attempts))
            while True:
                if latch.read() is not None: return dict(status='blocked',reason=latch.read(),attempts=attempts)
                if budget.read()!=attempts: return block('restart_budget_changed')
                code=child.poll()
                if code is None:
                    health=authenticated_probe(child,port,key,instance=INSTANCE,timeout=TIMEOUT_MS/1000,fresh=True)
                    code=child.poll()
                    if code is None:
                        if health.status!='healthy': return block('live_child_unhealthy')
                        sleep(.2)
                        continue
                if code==0: return dict(status='stopped',reason='normal_exit',attempts=attempts)
                _stop(child)
                child=None
                if attempts>=LIMIT: return block('restart_budget_exhausted')
                sleep(COOLDOWN)
                if not preflight(): return block('preflight_rejected')
                if not budget.reserve(attempts): return block('restart_reservation_rejected')
                attempts+=1
                try: child,port,key=_spawn(root,password,external_witness)
                except Exception: return block('replacement_unhealthy')
                _emit(dict(status='restarted',pid=child.pid,port=port,attempts=attempts))
        except KeyboardInterrupt:
            return dict(status='stopped',reason='operator_stop',attempts=attempts)
        finally:
            _stop(child)
            signal.signal(signal.SIGTERM,previous)


def child_main(root,external):
    from .local_service import running,_password,_hex
    password=_password(True,False)
    line=sys.stdin.buffer.readline(66)
    if len(line)!=65 or not line.endswith(b'\n'): raise ValueError('missing health key')
    key=_hex(line[:-1].decode('ascii'))
    with running(root,password=password,external_witness=external,_health_key=key) as (server,_,__,___,____):
        # The supervisor retains the pipe. EOF also stops a child whose parent died.
        def watch():
            sys.stdin.buffer.read(1)
            server.shutdown()
        watcher=Thread(target=watch,daemon=True)
        watcher.start()
        _emit(dict(port=server.server_port))
        server.serve_forever(poll_interval=.05)


if __name__=='__main__':
    if len(sys.argv) not in (3,4) or sys.argv[1]!='child': raise SystemExit(2)
    child_main(Path(sys.argv[2]),Path(sys.argv[3]) if len(sys.argv)==4 else None)
