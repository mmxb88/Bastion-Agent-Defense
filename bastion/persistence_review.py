"""Aggregate persistence observations; no enforcement or attribution.

Individual sources retain separate status. Task enumeration is permission
filtered; source failure never means absence. Polling is serialized by the
endpoint owner. The first observation is not a known-clean baseline.
"""
from dataclasses import dataclass
from math import isfinite
from threading import Lock
from time import perf_counter
from .windows_persistence_review import PersistenceMonitor,PersistenceReview
from .windows_service_review import ServiceMonitor,ServiceReview
from .windows_task_review import TaskMonitor,TaskReview
from .anchored_persistence import AnchoredPersistenceBaseline


@dataclass(frozen=True)
class PersistenceSummary:
    status:str
    startup:PersistenceReview
    services:ServiceReview
    tasks:TaskReview
    reference_changed:tuple=()


class PersistenceSensors:
    def __init__(self,*,startup=None,services=None,tasks=None,clock=perf_counter,task_interval=30,reference=None):
        if (startup is not None and type(startup) is not PersistenceMonitor
                or services is not None and type(services) is not ServiceMonitor
                or tasks is not None and type(tasks) is not TaskMonitor
                or reference is not None and type(reference) is not AnchoredPersistenceBaseline
                or not callable(clock) or type(task_interval) not in (int,float)
                or not isfinite(task_interval) or not 1<=task_interval<=120):
            raise ValueError('invalid persistence sensor policy')
        self._startup=startup if startup is not None else PersistenceMonitor()
        self._services=services if services is not None else ServiceMonitor()
        self._tasks=tasks if tasks is not None else TaskMonitor()
        self._clock,self._interval=clock,task_interval
        self._reference=reference
        self._task_at=None
        self._task_result=None
        self._last=None
        self._fault=False
        self._lock=Lock()

    def snapshots(self):
        return {'startup':self._startup.snapshot(),'services':self._services.snapshot(),
                'tasks':self._tasks.snapshot()}

    def poll(self):
        with self._lock:
            if self._fault:
                return PersistenceSummary('unavailable',PersistenceReview('unavailable'),
                    ServiceReview('unavailable'),TaskReview('unavailable'))
            startup=self._startup.poll()
            services=self._services.poll()
            try:
                now=self._clock()
                if (type(now) not in (int,float) or not isfinite(now) or now<0
                        or (self._last is not None and now<self._last)):
                    raise ValueError('invalid persistence clock')
                self._last=now
                if self._task_at is None or now-self._task_at>=self._interval:
                    tasks=self._tasks.poll()
                    self._task_at=now
                    self._task_result=tasks
                else:
                    # Cached task observation is explicitly marked, never
                    # repeated as a newly observed configuration change.
                    tasks=TaskReview('cached',self._task_result.entries) if self._task_result.status!='unavailable' else self._task_result
            except Exception:
                tasks=TaskReview('unavailable')
            states=(startup.status,services.status,tasks.status)
            if 'unavailable' in states:
                self._fault=True
                status='unavailable'
            elif 'review' in states:
                status='review'
            else:
                status='limited'
            changed=()
            if self._reference is not None:
                try:
                    if status=='unavailable':
                        # Only fresh, individually validated sources. Never treat
                        # an unavailable or cached source as empty or current.
                        fresh={name:monitor.snapshot() for name,monitor,observation in (
                            ('startup',self._startup,startup),('services',self._services,services),
                            ('tasks',self._tasks,tasks)) if observation.status in ('baseline','observed','review')}
                        if fresh:
                            changed=self._reference.compare_partial(fresh).changed
                    else:
                        changed=self._reference.compare(self.snapshots()).changed
                        if changed:
                            status='review'
                except Exception:
                    self._fault=True
                    status='unavailable'
            return PersistenceSummary(status,startup,services,tasks,changed)
