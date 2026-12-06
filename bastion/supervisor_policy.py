"""Strict supervisor construction from authenticated schema 5 configuration."""
import os
from .health import authenticated_probe, _validate
from .restart_budget import RestartBudget
from .restart_latch import RestartLatch
from .restart_supervisor import RestartSupervisor
from .startup import load, MAX_CONFIG
from .supervisor import Health


def launch_supervisor(process,port,read_config,checkpoint,config_key,*,instance,generation,
                      budget,latch,health_key,spawn,preflight):
    """Caller owns child, state provisioning, preflight and polling."""
    if not all(callable(f) for f in (read_config,spawn,preflight)):
        raise ValueError('invalid supervisor callbacks')
    data=read_config(MAX_CONFIG+1)
    cfg=load(data,checkpoint,config_key,instance=instance,generation=generation)
    if cfg.supervisor is None:
        raise ValueError('schema 5 supervisor policy required')
    limit,cooldown,timeout=cfg.supervisor
    _validate(health_key,instance)
    if type(budget) is not RestartBudget or type(latch) is not RestartLatch:
        raise ValueError('durable supervisor state required')
    if budget._limit!=limit or any(s._instance!=instance for s in (budget._store,latch._store)):
        raise ValueError('supervisor state mismatch')
    keys=(config_key,health_key,budget._store._key,latch._store._key)
    if len(set(keys))!=4 or os.path.samefile(budget._store._path,latch._store._path):
        raise ValueError('separate supervisor credentials and stores required')

    def unchanged():
        return read_config(MAX_CONFIG+1)==data

    def guarded_preflight():
        return unchanged() and preflight() is True and unchanged()

    def guarded_probe(child,child_port):
        if not unchanged():
            return Health('configuration_changed')
        return authenticated_probe(child,child_port,health_key,instance=instance,
                                   timeout=timeout/1000,fresh=True)

    return RestartSupervisor(process,port,spawn=spawn,preflight=guarded_preflight,
                             probe=guarded_probe,max_restarts=limit,cooldown=cooldown,
                             budget=budget,latch=latch)
