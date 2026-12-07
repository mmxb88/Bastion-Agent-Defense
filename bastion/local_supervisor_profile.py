"""Optional signed local supervisor profile and durable restart stores."""
import os
from .checkpoint_store import CheckpointStore
from .restart_budget import RestartBudget
from .restart_latch import RestartLatch
from .demo import INSTANCE,config

SUPERVISOR_KEYS=('restart-budget','restart-latch')
SUPERVISOR_FILES=('restart-budget','restart-latch','supervisor-lock')
LIMIT=2
COOLDOWN=1
TIMEOUT_MS=1000


def sample_config(supervised=False):
    cfg=config()
    if supervised:
        cfg['supervisor']=dict(max_restarts=LIMIT,cooldown=COOLDOWN,probe_timeout_ms=TIMEOUT_MS)
    return cfg


def stores(root,keys,*,initialize=False):
    from .local_service import _check,_write
    enabled=all(k in keys for k in SUPERVISOR_KEYS)
    if not enabled:
        if any(os.path.lexists(root/n) for n in SUPERVISOR_FILES):
            raise ValueError('unexpected supervisor state')
        return None,None
    if initialize:
        _write(root/'supervisor-lock',b'')
    else:
        for name in SUPERVISOR_FILES: _check(root/name)
    b=CheckpointStore(root/'restart-budget',keys['restart-budget'],instance=INSTANCE,stream='restart-budget',initialize=initialize)
    l=CheckpointStore(root/'restart-latch',keys['restart-latch'],instance=INSTANCE,stream='restart-latch',initialize=initialize)
    return RestartBudget(b,limit=LIMIT),RestartLatch(l)
