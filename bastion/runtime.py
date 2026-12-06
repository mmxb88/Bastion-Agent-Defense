"""Reference service lifecycle. Trusted authentication/listener remain external."""
from dataclasses import dataclass
import math
from time import time
from .backup_worker import BackupWorker
from .correlation import Correlator
from .context_review import ContextVerifier
from .context_telemetry import ContextTelemetry
from .context_journal import ContextJournal
from .context_policy import check_context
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
    context: str = 'disabled'


class Runtime:
    def __init__(self,guard,queue,sink,backup,horizon,restored,context=None):
        self.app,self._queue,self._sink,self._backup=guard,queue,sink,backup
        self.horizon,self.restored=horizon,restored
        self._monitor=VisibilityMonitor()
        self.context=context

    def health(self):
        return RuntimeHealth(self.app.inspect(),
                             self._monitor.sample(self._queue.snapshot(),self._sink.snapshot()),
                             self._backup.health(),
                             'disabled' if self.context is None else ('healthy' if self.context.healthy() else 'degraded'))

    def close(self,timeout=1):
        """Caller must first stop HTTP admission. No guaranteed final checkpoint."""
        if type(timeout) not in (int,float) or not math.isfinite(timeout) or not 0<=timeout<=10:
            raise ValueError('invalid timeout')
        drained=self._queue.close(timeout)
        stopped=self._backup.close(timeout)
        return drained and stopped


def launch(app,read_config,checkpoint,config_key,*,instance,generation,database,
           store,horizon,telemetry_key,allow_empty=False,queue_capacity=128,
           backup_interval=60,journal=None,wall_clock=time,
           context_verifier=None,context_journal=None,context_capacity=256,context_retention=120):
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
    context=None
    if context_verifier is not None or context_journal is not None:
        if (type(context_verifier) is not ContextVerifier or type(context_journal) is not ContextJournal
                or context_journal._anchor._stream!='context-journal-witnessed-rotating'):
            raise ValueError('witnessed encrypted context journal and verifier required')
        keys={context_journal._key,context_journal._anchor._key,context_journal._witness._key,
              *context_journal._rotation_keys,*(i.key for i in context_verifier._issuers.values())}
        if keys & {config_key,store._key,telemetry_key}:
            raise ValueError('context credentials overlap runtime')
        context=ContextTelemetry(telemetry,context_verifier,journal=context_journal,
                                 capacity=context_capacity,retention=context_retention)
    if cfg.context is not None:
        check_context(context,cfg.context,instance=instance,asset=cfg.asset,config_key=config_key)
    sink=DenialCollector(telemetry if context is None else context,telemetry_key,collector='gate',audience=instance)
    backup=BackupWorker(store,horizon,interval=backup_interval,wall_clock=wall_clock)
    restored=store.prepare(horizon,allow_empty=allow_empty,wall_clock=wall_clock)
    queue=QueuedDenials(sink,capacity=queue_capacity,journal=journal)
    try:
        guard=monitored_start(app,read_config,checkpoint,config_key,instance=instance,
                             generation=generation,database=database,denial_collector=queue)
        backup.start()
        return Runtime(guard,queue,sink,backup,horizon,restored,context)
    except BaseException:
        queue.close(2)
        backup.close(2)
        raise
