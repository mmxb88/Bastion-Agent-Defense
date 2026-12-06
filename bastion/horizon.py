"""Bounded long-window correlation of trusted, canonical actor identities."""
from collections import deque
from dataclasses import dataclass
from threading import Lock
from time import monotonic
import math
from .correlation import Event, KINDS
from .containment import _identifier


@dataclass(frozen=True)
class HorizonObservation:
    accepted: bool
    reason: str
    signals: tuple = ()


class Horizon:
    def __init__(self, *, window=3600, min_span=300, min_events=3,
                 capacity=8192, clock=monotonic, per_actor=None, per_asset=None, distributed_actors=None):
        if not all(type(v) is int for v in (window,min_span,min_events,capacity)):
            raise ValueError('invalid horizon limits')
        if not 1 <= min_span < window <= 86400 or not 3 <= min_events <= capacity <= 65536 or not callable(clock):
            raise ValueError('invalid horizon limits')
        if per_actor is not None and (type(per_actor) is not int or not min_events <= per_actor <= capacity):
            raise ValueError('invalid actor capacity')
        if per_asset is not None and (type(per_asset) is not int or not min_events <= per_asset <= capacity):
            raise ValueError('invalid asset capacity')
        if distributed_actors is not None and (type(distributed_actors) is not int or not 2 <= distributed_actors <= (capacity if per_asset is None else per_asset)):
            raise ValueError('invalid distributed threshold')
        self._asset_limit = capacity if per_asset is None else per_asset
        self._distributed = distributed_actors
        self._assets = {}
        self._actor_limit = capacity if per_actor is None else per_actor
        self._window,self._span,self._minimum,self._capacity=window,min_span,min_events,capacity
        self._clock=clock
        self._last=float('-inf')
        self._events=deque()
        self._actors={}
        self._lock=Lock()

    def observe(self,event):
        if type(event) is not Event or not _identifier(event.actor) or not _identifier(event.asset) or type(event.kind) is not str or event.kind not in KINDS:
            return HorizonObservation(False,'invalid_event')
        with self._lock:
            now=self._clock()
            if type(now) not in (int,float) or not math.isfinite(now) or now<self._last:
                return HorizonObservation(False,'clock_invalid')
            self._last=now
            while self._events and self._events[0][0]<=now-self._window:
                _,old=self._events.popleft()
                history=self._actors[old.actor]
                history.popleft()
                if not history:
                    del self._actors[old.actor]
                asset_history=self._assets[old.asset]
                asset_history.popleft()
                if not asset_history:
                    del self._assets[old.asset]
            if len(self._events)>=self._capacity:
                return HorizonObservation(False,'capacity')
            if len(self._actors.get(event.actor, ())) >= self._actor_limit:
                return HorizonObservation(False,'actor_capacity')
            if len(self._assets.get(event.asset, ())) >= self._asset_limit:
                return HorizonObservation(False,'asset_capacity')
            entry=(now,event)
            self._events.append(entry)
            history=self._actors.setdefault(event.actor,deque())
            history.append(entry)
            asset_history=self._assets.setdefault(event.asset,deque())
            asset_history.append(entry)
            signals=[]
            if len(history)>=self._minimum and now-history[0][0]>=self._span:
                kinds={e.kind for _,e in history}
                assets={e.asset for _,e in history}
                if len(kinds)>=2:
                    signals.append('persistent_activity')
                    if len(assets)>=2:
                        signals.append('cross_asset_activity')
            if self._distributed is not None and len(asset_history)>=max(self._minimum,self._distributed) and now-asset_history[0][0]>=self._span:
                if len({e.actor for _,e in asset_history})>=self._distributed and len({e.kind for _,e in asset_history})>=2:
                    signals.append('persistent_distributed_activity')
            return HorizonObservation(True,'observed',tuple(signals))
