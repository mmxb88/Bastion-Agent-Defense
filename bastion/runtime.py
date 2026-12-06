"""Reference service lifecycle. Trusted authentication/listener remain external."""
from dataclasses import dataclass
import math
from time import time
from .backup_worker import BackupWorker
from .correlation import Correlator
from .denial_collector import DenialCollector
from .horizon import Horizon
from .horizon_snapshot import _config
from .queued_denials import QueuedDenials
from .snapshot_store import SnapshotStore
from .startup import MAX_CONFIG, load
from .telemetry import Collector, Telemetry
from .visibility import VisibilityMonitor
from .watchdog import monitored_start


@dataclass(frozen=True)
class RuntimeHealth:
    configuration: str
    visibility: object
    backup: object


class Runtime:
    def __init__(self,guard,queue,sink,backup,horizon,restored):
        self.app,self._queue,self._sink,self._backup=guard,queue,sink,backup
        self.horizon,self.restored=horizon,restored
        self._monitor=VisibilityMonitor()

    def health(self):
        return RuntimeHealth(self.app.inspect(),
                             self._monitor.sample(self._queue.snapshot(),self._sink.snapshot()),
                             self._backup.health())

    def close(self,timeout=1):
        """Caller must first stop HTTP admission. No guaranteed final checkpoint."""
        if type(timeout) not in (int,float) or not math.isfinite(timeout) or not 0<=timeout<=10:
            raise ValueError('invalid timeout')
        drained=self._queue.close(timeout)
        stopped=self._backup.close(timeout)
        return drained and stopped


def launch(app,read_config,checkpoint,config_key,*,instance,generation,database,
           store,horizon,telemetry_key,allow_empty=False,queue_capacity=128,
           backup_interval=60,journal=None,wall_clock=time):
    """Provisioning and trusted listener ownership are external. Never reset evidence."""
    if type(store) is not SnapshotStore or type(horizon) is not Horizon:
        raise ValueError('invalid runtime components')
    if horizon._last!=float('-inf') or horizon._events or horizon._actors or horizon._assets:
        raise ValueError('unused horizon required')
    data=read_config(MAX_CONFIG+1)
    cfg=load(data,checkpoint,config_key,instance=instance,generation=generation)
    if store._instance!=instance:
        raise ValueError('snapshot instance mismatch')
    if cfg.runtime is not None:
        expected=cfg.runtime
        actual=tuple(_config(horizon))+(queue_capacity,backup_interval,allow_empty)
        if any(type(a) is not type(b) or a!=b for a,b in zip(actual,expected)):
            raise ValueError('runtime policy mismatch')
    if telemetry_key==config_key or telemetry_key==store._key or store._key==config_key:
        raise ValueError('distinct component keys required')
    telemetry=Telemetry(Correlator(),{'gate':Collector(telemetry_key,frozenset({cfg.asset}),
                         frozenset({'access_denied'}))},audience=instance,horizon=horizon)
    sink=DenialCollector(telemetry,telemetry_key,collector='gate',audience=instance)
    backup=BackupWorker(store,horizon,interval=backup_interval,wall_clock=wall_clock)
    restored=store.prepare(horizon,allow_empty=allow_empty,wall_clock=wall_clock)
    queue=QueuedDenials(sink,capacity=queue_capacity,journal=journal)
    try:
        guard=monitored_start(app,read_config,checkpoint,config_key,instance=instance,
                             generation=generation,database=database,denial_collector=queue)
        backup.start()
        return Runtime(guard,queue,sink,backup,horizon,restored)
    except BaseException:
        queue.close(2)
        backup.close(2)
        raise
